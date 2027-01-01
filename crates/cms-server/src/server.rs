use crate::ai::{self, AiSlotGuard};
use crate::config::CmsConfig;
use crate::crawler_pulse::{
    bot_ranges_meta, build_crawl_event_rich, build_crawler_pulse_with_diagnostics,
    load_cached_bot_ranges, parse_access_logs, sync_official_bot_ranges, CrawlerDiagnostics,
};
use crate::guardrails::{constant_time_eq, is_same_origin_csrf_safe_ext};
use crate::log_tailer::{spawn_log_tailer, LogTailerStatus};
use crate::media::decode_base64;
use crate::smtp::send_smtp_email;
use crate::storage::{
    AdminBranding, AdminUserPublic, ApiToken, CmsStorage, PublicApiPolicy, RedirectRule,
    SmtpConfig, TransferToken, WebhookSubscription,
};
use crate::webhooks::{deliver_webhook_now, dispatch_webhooks_async, download_remote_image};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeeml_cms_core::{
    analyze_site_health_with_templates, audit_entry, find_starter_template,
    list_builtin_page_templates, list_starter_templates, render_document_html_with_template,
    render_document_html_with_template_and_state, render_entry_markdown, render_llms_full_txt,
    render_llms_txt, render_rss_xml, render_sitemap_xml,
    resolve_effective_template, strip_private_fields, validate_entry,
    validate_entry_against_schema_with_components, validate_integrations, validate_site_layout,
    ComponentSchema, ContentEntry, ContentTypeSchema, CustomThemeShell, EntryStatus, PageTemplate,
    RedirectInfo, SiteIntegrations, SiteLayout, StarterTemplate, ThemeTokens,
};

const EMBED_ADMIN_HTML: &str = include_str!("../../../admin_ui/index.html");
const EMBED_ADMIN_JS: &str = include_str!("../../../admin_ui/app.js");
const EMBED_ADMIN_CSS: &str = include_str!("../../../admin_ui/styles.css");
const EMBED_BRAND_LOCKUP_SVG: &str = include_str!("../../../admin_ui/brand-lockup.svg");
const EMBED_BRAND_FAVICON_SVG: &str = include_str!("../../../admin_ui/brand-favicon.svg");
const EMBED_CMS_CORE_WASM: &[u8] = include_bytes!("../../../admin_ui/cms_core.wasm");

struct ActiveConnGuard(Arc<AtomicUsize>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

static PROXY_TRUST_WARNING: AtomicBool = AtomicBool::new(false);
static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);
static LAUNCH_EXE_PATH: OnceLock<std::path::PathBuf> = OnceLock::new();
static PENDING_RESTART_VERSION: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static LOG_TAILER_STATUS: OnceLock<Arc<Mutex<LogTailerStatus>>> = OnceLock::new();

pub fn record_launch_exe_path(path: Option<std::path::PathBuf>) {
    if let Some(p) = path {
        let _ = LAUNCH_EXE_PATH.set(p);
    }
}

fn set_pending_restart_version(ver: Option<String>) {
    let cell = PENDING_RESTART_VERSION.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = ver;
    }
}

fn get_pending_restart_version() -> Option<String> {
    PENDING_RESTART_VERSION
        .get()
        .and_then(|c| c.lock().ok().and_then(|g| g.clone()))
}

fn effective_pending_restart_version(data_dir: &std::path::Path) -> Option<String> {
    get_pending_restart_version()
        .or_else(|| crate::updater::active_pending_upgrade(data_dir).map(|p| p.to_version))
}

fn get_log_tailer_status() -> Arc<Mutex<LogTailerStatus>> {
    Arc::clone(LOG_TAILER_STATUS.get_or_init(|| Arc::new(Mutex::new(LogTailerStatus::default()))))
}

pub(crate) fn current_crawler_diagnostics(cfg: &CmsConfig) -> CrawlerDiagnostics {
    let tailer = get_log_tailer_status()
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let (synced_epoch, cidr_count) = bot_ranges_meta();
    CrawlerDiagnostics {
        proxy_trust_warning: PROXY_TRUST_WARNING.load(Ordering::Relaxed),
        trusted_proxies_configured: cfg.trusted_proxies.len(),
        tailer_enabled: !cfg.access_log_paths.is_empty(),
        tailer_paths: cfg
            .access_log_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect(),
        tailer_last_poll_epoch: tailer.last_poll_epoch,
        tailer_lines_read: tailer.total_lines_read,
        tailer_events_ingested: tailer.total_events_ingested,
        tailer_last_error: tailer.last_error,
        bot_ranges_last_synced_epoch: synced_epoch,
        bot_ranges_cidr_count: cidr_count,
        bot_ip_sync_enabled: cfg.bot_ip_sync_enabled,
    }
}

pub fn run_server(cfg: CmsConfig, storage: Arc<CmsStorage>) -> Result<(), String> {
    let addr = format!("{}:{}", cfg.host, cfg.port);
    let restarting = std::env::var("ZEEML_CMS_RESTARTING").as_deref() == Ok("1");
    let max_bind_attempts = if restarting { 50 } else { 1 };
    let mut bound = None;
    let mut last_bind_err = String::new();
    for attempt in 0..max_bind_attempts {
        match TcpListener::bind(&addr) {
            Ok(l) => {
                bound = Some(l);
                break;
            }
            Err(e) => {
                last_bind_err = e.to_string();
                if attempt + 1 < max_bind_attempts {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    let listener = bound
        .ok_or_else(|| format!("Failed binding {addr} (strict port binding): {last_bind_err}"))?;
    let active_conns = Arc::new(AtomicUsize::new(0));

    // Load cached official bot IP ranges into memory before serving traffic
    load_cached_bot_ranges(&storage);

    // Optional built-in pure-Rust access log tailer (ZEEML_CMS_ACCESS_LOG)
    let tailer_status = get_log_tailer_status();
    if !cfg.access_log_paths.is_empty() {
        if let Ok(mut st) = tailer_status.lock() {
            st.enabled = true;
            st.paths = cfg
                .access_log_paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect();
        }
        spawn_log_tailer(
            cfg.access_log_paths.clone(),
            cfg.access_log_poll_secs,
            Arc::clone(&storage),
            Arc::clone(&tailer_status),
        );
    }

    // Optional daily official bot IP feed sync (strictly allowlisted HTTPS feeds)
    if cfg.bot_ip_sync_enabled {
        let sync_store = Arc::clone(&storage);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            loop {
                let (last_sync, _) = bot_ranges_meta();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if last_sync.map(|t| now.saturating_sub(t) >= 86_400).unwrap_or(true) {
                    let _ = sync_official_bot_ranges(&sync_store);
                }
                std::thread::sleep(Duration::from_secs(86_400));
            }
        });
    }

    // P2 Background Scheduled Publish / Unpublish worker (checks every 30s) + hourly session sweep
    {
        let sched_store = Arc::clone(&storage);
        std::thread::spawn(move || {
            let mut ticks: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_secs(30));
                let _ = run_scheduled_transitions(Arc::clone(&sched_store));
                ticks = ticks.wrapping_add(1);
                if ticks % 120 == 0 {
                    let _ = sched_store.prune_expired_sessions();
                }
            }
        });
    }

    println!("====================================================");
    println!("[zeeml-cms] Dual-Mode Rust CMS active on http://{addr}");
    println!(
        "[zeeml-cms] Admin UI: http://{addr}/admin ({})",
        if cfg.dev_ui_from_disk {
            "dev hot-reload from disk"
        } else {
            "embedded binary assets"
        }
    );
    println!(
        "[zeeml-cms] Mode: {} | MaxConns: {} | Timeout: {}s | TrustedProxies: {} | LogTailer: {} | BotIPSync: {} | MCP={} | AI={} | TTS={}",
        if cfg.is_prod { "production" } else { "development" },
        cfg.max_concurrent_conns,
        cfg.socket_timeout_secs,
        cfg.trusted_proxies.len(),
        if cfg.access_log_paths.is_empty() { "off" } else { "on" },
        if cfg.bot_ip_sync_enabled { "on" } else { "off" },
        if cfg.mcp_enabled { "on" } else { "off" },
        cfg.ai_sidecar_url.as_deref().unwrap_or("disabled"),
        cfg.tts_sidecar_url.as_deref().unwrap_or("disabled")
    );
    println!("====================================================");

    for incoming in listener.incoming() {
        if RESTART_REQUESTED.load(Ordering::SeqCst) {
            break;
        }
        if let Ok(mut stream) = incoming {
            if RESTART_REQUESTED.load(Ordering::SeqCst) {
                break;
            }
            let cur = active_conns.fetch_add(1, Ordering::SeqCst);
            if cur >= cfg.max_concurrent_conns {
                active_conns.fetch_sub(1, Ordering::SeqCst);
                let _ = write_text(
                    &mut stream,
                    503,
                    "text/plain; charset=utf-8",
                    "503 Service Unavailable: too many concurrent connections",
                    true,
                    None,
                );
                continue;
            }
            let guard = ActiveConnGuard(Arc::clone(&active_conns));
            let cfg_clone = cfg.clone();
            let store_clone = Arc::clone(&storage);
            std::thread::spawn(move || {
                let _guard = guard;
                let _ = handle_connection(stream, &cfg_clone, store_clone);
            });
        }
    }
    if RESTART_REQUESTED.load(Ordering::SeqCst) {
        // Drain active HTTP connections briefly before releasing port & redb lock
        for _ in 0..30 {
            if active_conns.load(Ordering::SeqCst) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(listener);
        let raw_exe = LAUNCH_EXE_PATH
            .get()
            .cloned()
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| "Unable to determine executable path for restart".to_string())?;
        let exe_str = raw_exe.to_string_lossy();
        let cleaned = exe_str
            .strip_suffix(" (deleted)")
            .unwrap_or(&exe_str);
        let target_exe = if let Some(s) = cleaned.strip_suffix(".exe.old") {
            std::path::PathBuf::from(format!("{s}.exe"))
        } else if let Some(s) = cleaned.strip_suffix(".old") {
            std::path::PathBuf::from(s)
        } else {
            std::path::PathBuf::from(cleaned)
        };
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        std::process::Command::new(&target_exe)
            .args(&args)
            .env("ZEEML_CMS_RESTARTING", "1")
            .spawn()
            .map_err(|e| format!("Failed spawning restarted binary '{}': {e}", target_exe.display()))?;
        std::process::exit(0);
    }
    Ok(())
}

fn load_admin_asset(cfg: &CmsConfig, rel_name: &str, embedded: &'static str) -> String {
    if cfg.dev_ui_from_disk {
        let p = cfg.admin_ui_dir.join(rel_name);
        if let Ok(content) = fs::read_to_string(&p) {
            return content;
        }
    }
    embedded.to_string()
}

pub(crate) fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn normalize_schedule_iso(raw: &str) -> String {
    let t = raw.trim();
    if t.len() == 16 && t.contains('T') {
        format!("{t}:00Z")
    } else if t.len() == 19 && !t.ends_with('Z') {
        format!("{t}Z")
    } else {
        t.to_string()
    }
}

/// Runs due scheduled publish/unpublish transitions across all entries.
fn run_scheduled_transitions(storage: Arc<CmsStorage>) -> (usize, usize) {
    let now = now_iso_utc();
    let entries = storage.list_entries().unwrap_or_default();
    let mut published_count = 0usize;
    let mut unpublished_count = 0usize;

    for mut entry in entries {
        let mut changed = false;
        if entry.status == EntryStatus::Draft {
            if let Some(ref pub_at) = entry.publish_at {
                if !pub_at.trim().is_empty() && normalize_schedule_iso(pub_at) <= now {
                    entry.status = EntryStatus::Published;
                    entry.published_at = now.clone();
                    entry.updated_at = now.clone();
                    entry.publish_at = None;
                    changed = true;
                    published_count += 1;
                }
            }
        }
        if entry.status == EntryStatus::Published {
            if let Some(ref unpub_at) = entry.unpublish_at {
                if !unpub_at.trim().is_empty() && normalize_schedule_iso(unpub_at) <= now {
                    entry.status = EntryStatus::Archived;
                    entry.updated_at = now.clone();
                    entry.unpublish_at = None;
                    changed = true;
                    unpublished_count += 1;
                }
            }
        }
        if changed && storage.put_entry(&entry).is_ok() {
            let ev = if entry.status == EntryStatus::Published {
                "entry.published"
            } else {
                "entry.updated"
            };
            dispatch_webhooks_async(
                Arc::clone(&storage),
                ev,
                json!({ "slug": entry.slug, "scheduled": true, "status": entry.status }),
            );
        }
    }
    (published_count, unpublished_count)
}

fn fnv1a_etag(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("W/\"{hash:016x}-{}\"", bytes.len())
}

fn parse_query_params(raw_target: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some((_, q)) = raw_target.split_once('?') else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

const SESSION_COOKIE_NAME: &str = "zcms_session";
const SESSION_TTL_SECS: u64 = 7 * 86_400;
const LOGIN_WINDOW_SECS: u64 = 900; // 15 minutes
const LOGIN_MAX_FAILURES_PER_PAIR: usize = 5;
const LOGIN_MAX_FAILURES_PER_IP: usize = 20;

struct LoginRateLimiter {
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl LoginRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check_locked(&self, checks: &[(&str, usize)]) -> Option<u64> {
        let now = Instant::now();
        let window = Duration::from_secs(LOGIN_WINDOW_SECS);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut max_retry: Option<u64> = None;
        for (k, max_failures) in checks {
            if let Some(times) = map.get_mut(*k) {
                times.retain(|t| now.duration_since(*t) < window);
                if times.len() >= *max_failures {
                    let oldest = times[0];
                    let elapsed = now.duration_since(oldest).as_secs();
                    let retry = LOGIN_WINDOW_SECS.saturating_sub(elapsed).max(1);
                    max_retry = Some(max_retry.map_or(retry, |cur| cur.max(retry)));
                }
            }
        }
        max_retry
    }

    fn record_failure(&self, keys: &[&str]) {
        let now = Instant::now();
        let window = Duration::from_secs(LOGIN_WINDOW_SECS);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.retain(|_, v| {
                v.retain(|t| now.duration_since(*t) < window);
                !v.is_empty()
            });
        }
        for k in keys {
            let entry = map.entry((*k).to_string()).or_default();
            entry.retain(|t| now.duration_since(*t) < window);
            entry.push(now);
        }
    }

    fn clear_key(&self, key: &str) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
    }
}

fn login_limiter() -> &'static LoginRateLimiter {
    static LIMITER: OnceLock<LoginRateLimiter> = OnceLock::new();
    LIMITER.get_or_init(LoginRateLimiter::new)
}

const FORM_WINDOW_SECS: u64 = 60;
const FORM_MAX_PER_IP: usize = 10;

struct FormRateLimiter {
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl FormRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check_and_record(&self, key: &str) -> Option<u64> {
        let now = Instant::now();
        let window = Duration::from_secs(FORM_WINDOW_SECS);
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 10_000 {
            map.retain(|_, v| {
                v.retain(|t| now.duration_since(*t) < window);
                !v.is_empty()
            });
        }
        let times = map.entry(key.to_string()).or_default();
        times.retain(|t| now.duration_since(*t) < window);
        if times.len() >= FORM_MAX_PER_IP {
            let elapsed = now.duration_since(times[0]).as_secs();
            return Some(FORM_WINDOW_SECS.saturating_sub(elapsed).max(1));
        }
        times.push(now);
        None
    }
}

fn form_limiter() -> &'static FormRateLimiter {
    static LIMITER: OnceLock<FormRateLimiter> = OnceLock::new();
    LIMITER.get_or_init(FormRateLimiter::new)
}

pub(crate) enum AuthIdentity {
    AdminSession(AdminUserPublic),
    EnvMasterToken,
    ScopedToken(ApiToken),
    TransferToken(TransferToken),
    Anonymous,
}

pub(crate) fn log_audit(storage: &CmsStorage, identity: &AuthIdentity, action: &str, target: &str, details: &str) {
    let (actor, role) = match identity {
        AuthIdentity::AdminSession(u) => (u.email.clone(), u.role.clone()),
        AuthIdentity::EnvMasterToken => ("env_master_token".to_string(), "super_admin".to_string()),
        AuthIdentity::ScopedToken(t) => (format!("api_token:{}", t.name), t.scope.clone()),
        AuthIdentity::TransferToken(t) => (format!("transfer_token:{}", t.name), t.scope.clone()),
        AuthIdentity::Anonymous => ("dev_open".to_string(), "system".to_string()),
    };
    let _ = storage.record_audit_log(&actor, &role, action, target, details);
}

fn extract_cookie(cookie_hdr: Option<&str>, name: &str) -> Option<String> {
    let raw = cookie_hdr?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub(crate) fn resolve_identity(
    cfg: &CmsConfig,
    storage: &CmsStorage,
    auth_header: Option<&str>,
    cookie_header: Option<&str>,
) -> AuthIdentity {
    if let Some(provided) = auth_header {
        let token = provided
            .strip_prefix("Bearer ")
            .or_else(|| provided.strip_prefix("bearer "))
            .unwrap_or(provided)
            .trim();
        if let Some(expected) = cfg.api_token.as_deref() {
            if constant_time_eq(token.as_bytes(), expected.as_bytes()) {
                return AuthIdentity::EnvMasterToken;
            }
        }
        if let Ok(Some(api_tok)) = storage.verify_api_token(token) {
            return AuthIdentity::ScopedToken(api_tok);
        }
        if let Ok(Some(tr_tok)) = storage.verify_transfer_token(token) {
            return AuthIdentity::TransferToken(tr_tok);
        }
    }
    if let Some(raw_cookie) = extract_cookie(cookie_header, SESSION_COOKIE_NAME) {
        if let Ok(Some(sess)) = storage.validate_session(&raw_cookie) {
            return AuthIdentity::AdminSession(AdminUserPublic {
                id: sess.user_id,
                email: sess.email,
                name: sess.name,
                role: sess.role,
                created_at_epoch_sec: sess.created_at_epoch_sec,
            });
        }
    }
    AuthIdentity::Anonymous
}

fn required_permission(method: &str, path: &str) -> &'static str {
    let is_write = matches!(method, "POST" | "PUT" | "DELETE");
    if path.starts_with("/api/v1/tokens")
        || path.starts_with("/api/v1/transfer")
        || path.starts_with("/api/v1/users")
        || path.starts_with("/api/v1/settings/")
        || path.starts_with("/api/v1/system/")
        || path.starts_with("/api/v1/audit-logs")
    {
        return "admin:full";
    }
    if path.starts_with("/api/v1/webhooks") || path.starts_with("/api/v1/forms/submissions") {
        return "webhooks:manage";
    }
    if path == "/api/v1/ai/tts" {
        return "media:write";
    }
    if path.starts_with("/api/v1/ai/") {
        return if is_write { "entries:write" } else { "entries:read" };
    }
    if path.starts_with("/api/v1/media") {
        return if is_write { "media:write" } else { "entries:read" };
    }
    if path == "/api/v1/seo/logs/ingest" && is_write {
        return "seo:ingest";
    }
    if path.starts_with("/api/v1/seo/") {
        return if is_write { "seo:write" } else { "seo:read" };
    }
    if path.starts_with("/api/v1/migrate/") {
        return "settings:write";
    }
    if path.starts_with("/api/v1/theme")
        || path.starts_with("/api/v1/layout")
        || path.starts_with("/api/v1/integrations")
        || path.starts_with("/api/v1/redirects")
        || path.starts_with("/api/v1/templates")
        || path.starts_with("/api/v1/page-templates")
        || path.starts_with("/api/v1/schemas")
    {
        return if is_write { "settings:write" } else { "entries:read" };
    }
    if is_write {
        "entries:write"
    } else {
        "entries:read"
    }
}

fn role_allows(role: &str, method: &str, path: &str) -> bool {
    let is_write = matches!(method, "POST" | "PUT" | "DELETE");
    match role {
        "super_admin" => true,
        "editor" => {
            !path.starts_with("/api/v1/users")
                && !path.starts_with("/api/v1/tokens")
                && !path.starts_with("/api/v1/transfer")
                && !path.starts_with("/api/v1/settings/")
                && !path.starts_with("/api/v1/system/")
        }
        "author" => {
            if path == "/api/v1/auth/me/password"
                || path == "/api/v1/preview"
                || path == "/api/v1/settings/branding"
            {
                return true;
            }
            if !is_write {
                return !path.starts_with("/api/v1/users")
                    && !path.starts_with("/api/v1/tokens")
                    && !path.starts_with("/api/v1/transfer")
                    && !path.starts_with("/api/v1/audit-logs")
                    && !path.starts_with("/api/v1/system/")
                    && !path.starts_with("/api/v1/webhooks");
            }
            // Authors can create/edit drafts, submit for review, and upload/update media
            method == "POST"
                && (path == "/api/v1/entries"
                    || path == "/api/v1/entries/workflow"
                    || path == "/api/v1/media"
                    || path == "/api/v1/media/update"
                    || path == "/api/v1/ai/grammar"
                    || path == "/api/v1/ai/rewrite"
                    || path == "/api/v1/ai/detect"
                    || path == "/api/v1/ai/tts")
        }
        _ => false,
    }
}

fn token_allows(tok: &ApiToken, method: &str, path: &str) -> bool {
    let is_write = matches!(method, "POST" | "PUT" | "DELETE");
    let req_perm = required_permission(method, path);
    match tok.scope.as_str() {
        "full_access" => true,
        "read_only" => !is_write && req_perm != "admin:full" && req_perm != "webhooks:manage",
        "custom" => tok.permissions.iter().any(|p| {
            p == req_perm || p == "*" || (req_perm == "seo:ingest" && p == "seo:write")
        }),
        _ => false,
    }
}

fn is_sensitive_admin_get(path: &str) -> bool {
    path == "/api/v1/tokens"
        || path == "/api/v1/transfer-tokens"
        || path == "/api/v1/transfer/pull"
        || path == "/api/v1/audit-logs"
        || path == "/api/v1/users"
        || path == "/api/v1/webhooks"
        || path == "/api/v1/webhooks/deliveries"
        || path == "/api/v1/forms/submissions"
        || path == "/api/v1/revisions"
        || path == "/api/v1/integrations"
        || path == "/api/v1/theme/shell"
        || path == "/api/v1/seo/setup-snippets"
        || path == "/api/v1/system/backup"
        || path == "/api/v1/system/diagnostic"
        || path == "/api/v1/ai/status"
        || path.starts_with("/api/v1/system/upgrades")
        || (path.starts_with("/api/v1/settings/") && path != "/api/v1/settings/branding")
}

fn public_policy_allows_anonymous(policy: &PublicApiPolicy, method: &str, path: &str) -> bool {
    if method == "POST" && path == "/api/v1/forms/submit" {
        return policy.forms_submit;
    }
    if method != "GET" {
        return true;
    }
    if matches!(
        path,
        "/api/v1/health"
            | "/api/v1/settings/branding"
            | "/api/v1/templates"
            | "/api/v1/page-templates"
            | "/api/v1/redirects"
    ) {
        return true;
    }
    if path == "/api/v1/entries" {
        return policy.entries_read;
    }
    if path == "/api/v1/media" {
        return policy.media_read;
    }
    if path == "/api/v1/theme" || path == "/api/v1/layout" {
        return policy.theme_layout_read;
    }
    if path == "/api/v1/schemas" || path == "/api/v1/components" {
        return policy.schemas_read;
    }
    if path == "/api/v1/seo/site-health" || path == "/api/v1/seo/crawler-pulse" {
        return policy.seo_read;
    }
    false
}

fn build_session_cookie(raw_token: &str, max_age_secs: u64, is_prod: bool) -> String {
    let secure = if is_prod { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={raw_token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{secure}"
    )
}

const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_HEADER_COUNT: usize = 64;

enum LineRead {
    Ok(String),
    Eof,
    TooLong,
}

fn read_line_limited<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<LineRead, std::io::Error> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Ok(String::from_utf8_lossy(&buf).to_string()))
            };
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                reader.consume(take);
                return Ok(LineRead::TooLong);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(LineRead::Ok(String::from_utf8_lossy(&buf).to_string()));
        } else {
            let len = available.len();
            if buf.len() + len > max_bytes {
                reader.consume(len);
                return Ok(LineRead::TooLong);
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
}

/// Resolves the effective client IP for login rate limiting and crawl analytics.
/// Only trusts `CF-Connecting-IP` / `True-Client-IP` / `X-Real-IP` / `X-Forwarded-For`
/// when the direct TCP peer is explicitly listed in `ZEEML_CMS_TRUSTED_PROXIES`.
fn resolve_client_ip(
    socket_ip: Option<std::net::IpAddr>,
    trusted_proxies: &[std::net::IpAddr],
    xff: Option<&str>,
    x_real_ip: Option<&str>,
    cf_connecting_ip: Option<&str>,
    true_client_ip: Option<&str>,
) -> String {
    let peer_is_trusted = socket_ip
        .map(|ip| trusted_proxies.contains(&ip))
        .unwrap_or(false);
    if peer_is_trusted {
        for candidate in [cf_connecting_ip, true_client_ip, x_real_ip].into_iter().flatten() {
            let trimmed = candidate.trim();
            if let Ok(parsed) = trimmed.parse::<std::net::IpAddr>() {
                if !trusted_proxies.contains(&parsed) {
                    return parsed.to_string();
                }
            }
        }
        if let Some(raw_xff) = xff {
            for hop in raw_xff.rsplit(',') {
                let candidate = hop.trim();
                if let Ok(parsed) = candidate.parse::<std::net::IpAddr>() {
                    if !trusted_proxies.contains(&parsed) {
                        return parsed.to_string();
                    }
                }
            }
        }
    }
    socket_ip.map(|ip| ip.to_string()).unwrap_or_default()
}

pub(crate) fn handle_connection(
    mut stream: TcpStream,
    cfg: &CmsConfig,
    storage: Arc<CmsStorage>,
) -> Result<(), std::io::Error> {
    let req_started = Instant::now();
    let header_timeout = Duration::from_secs(cfg.socket_timeout_secs.min(5).max(1));
    let timeout = Duration::from_secs(cfg.socket_timeout_secs);
    let _ = stream.set_read_timeout(Some(header_timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let socket_ip = stream.peer_addr().ok().map(|a| a.ip());

    let mut reader = BufReader::new(stream.try_clone()?);
    let request_line = match read_line_limited(&mut reader, MAX_HEADER_LINE_BYTES)? {
        LineRead::Eof => return Ok(()),
        LineRead::TooLong => {
            return write_text(&mut stream, 414, "text/plain; charset=utf-8", "414 URI Too Long", true, None);
        }
        LineRead::Ok(s) => s,
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_text(&mut stream, 400, "text/plain; charset=utf-8", "400 Bad Request", true, None);
    }
    let method = parts[0];
    let raw_target = parts[1];
    let path = raw_target.split('?').next().unwrap_or("/");
    let query = parse_query_params(raw_target);

    let mut content_length: usize = 0;
    let mut seen_content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut user_agent = String::new();
    let mut if_none_match = String::new();
    let mut range_header: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut cookie_header: Option<String> = None;
    let mut content_type_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut referer_header: Option<String> = None;
    let mut sec_fetch_site_header: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut xff_header: Option<String> = None;
    let mut x_real_ip_header: Option<String> = None;
    let mut cf_connecting_ip_header: Option<String> = None;
    let mut true_client_ip_header: Option<String> = None;
    let mut cf_cache_status_header: Option<String> = None;
    let mut header_count: usize = 0;

    loop {
        let line = match read_line_limited(&mut reader, MAX_HEADER_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                return write_text(&mut stream, 431, "text/plain; charset=utf-8", "431 Request Header Fields Too Large", true, None);
            }
            LineRead::Ok(s) => s,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return write_text(&mut stream, 431, "text/plain; charset=utf-8", "431 Too Many Headers", true, None);
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                let Ok(parsed) = val.parse::<usize>() else {
                    return write_text(&mut stream, 400, "text/plain; charset=utf-8", "400 Bad Request: invalid Content-Length", true, None);
                };
                if let Some(prev) = seen_content_length {
                    if prev != parsed {
                        return write_text(&mut stream, 400, "text/plain; charset=utf-8", "400 Bad Request: conflicting Content-Length headers", true, None);
                    }
                }
                seen_content_length = Some(parsed);
                content_length = parsed;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
            } else if k.eq_ignore_ascii_case("range") {
                range_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("user-agent") {
                user_agent = val.to_string();
            } else if k.eq_ignore_ascii_case("if-none-match") {
                if_none_match = val.to_string();
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("cookie") {
                cookie_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("origin") {
                origin_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("referer") {
                referer_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("x-forwarded-for") {
                xff_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("x-real-ip") {
                x_real_ip_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("cf-connecting-ip") {
                cf_connecting_ip_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("true-client-ip") {
                true_client_ip_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("cf-cache-status") {
                cf_cache_status_header = Some(val.to_string());
            }
        }
    }

    if has_transfer_encoding {
        if seen_content_length.is_some() {
            return write_text(&mut stream, 400, "text/plain; charset=utf-8", "400 Bad Request: Content-Length and Transfer-Encoding cannot coexist", true, None);
        }
        return write_text(&mut stream, 501, "text/plain; charset=utf-8", "501 Not Implemented: Transfer-Encoding is not supported", true, None);
    }
    let _ = stream.set_read_timeout(Some(timeout));

    if cfg.trusted_proxies.is_empty()
        && (cf_connecting_ip_header.is_some()
            || true_client_ip_header.is_some()
            || x_real_ip_header.is_some()
            || xff_header.is_some())
    {
        PROXY_TRUST_WARNING.store(true, Ordering::Relaxed);
    }

    let peer_ip = resolve_client_ip(
        socket_ip,
        &cfg.trusted_proxies,
        xff_header.as_deref(),
        x_real_ip_header.as_deref(),
        cf_connecting_ip_header.as_deref(),
        true_client_ip_header.as_deref(),
    );

    // 1. Admin UI routes (Guardrail #1 & #7: always noindex, nofollow)
    if method == "GET" && (path == "/admin" || path == "/admin/") {
        let html = load_admin_asset(cfg, "index.html", EMBED_ADMIN_HTML);
        let admin_headers = "X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob: https: http:; media-src 'self' blob: data:; connect-src 'self'; frame-src 'self' blob: data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'\r\n";
        return write_bytes_with_headers(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            html.as_bytes(),
            true,
            None,
            None,
            None,
            Some(admin_headers),
        );
    }
    if method == "GET" && path == "/admin/app.js" {
        let js = load_admin_asset(cfg, "app.js", EMBED_ADMIN_JS);
        return write_text(&mut stream, 200, "application/javascript; charset=utf-8", &js, true, None);
    }
    if method == "GET" && path == "/admin/styles.css" {
        let css = load_admin_asset(cfg, "styles.css", EMBED_ADMIN_CSS);
        return write_text(&mut stream, 200, "text/css; charset=utf-8", &css, true, None);
    }
    if method == "GET" && path == "/admin/brand-lockup.svg" {
        let svg = load_admin_asset(cfg, "brand-lockup.svg", EMBED_BRAND_LOCKUP_SVG);
        return write_bytes(&mut stream, 200, "image/svg+xml", svg.as_bytes(), true, Some("public, max-age=86400"), None);
    }
    if method == "GET" && (path == "/admin/brand-favicon.svg" || path == "/favicon.svg") {
        let svg = load_admin_asset(cfg, "brand-favicon.svg", EMBED_BRAND_FAVICON_SVG);
        return write_bytes(&mut stream, 200, "image/svg+xml", svg.as_bytes(), true, Some("public, max-age=86400"), None);
    }
    if method == "GET" && path == "/admin/cms_core.wasm" {
        if cfg.dev_ui_from_disk {
            let wasm_candidates = [
                cfg.admin_ui_dir.join("cms_core.wasm"),
                std::path::PathBuf::from("target/wasm32-unknown-unknown/release/zeeml_cms_core.wasm"),
            ];
            for cand in wasm_candidates {
                if let Ok(bytes) = fs::read(&cand) {
                    return write_bytes(&mut stream, 200, "application/wasm", &bytes, true, None, None);
                }
            }
        }
        return write_bytes(
            &mut stream,
            200,
            "application/wasm",
            EMBED_CMS_CORE_WASM,
            true,
            Some("public, max-age=3600"),
            None,
        );
    }

    // 2. Public Media serving (/media/<id>) with O(1) RAM streaming & RFC 9110 HTTP 206/416 Range support
    if method == "GET" && path.starts_with("/media/") {
        let id = path.trim_start_matches("/media/");
        return match storage.open_media_file(id) {
            Ok(Some((asset, mut file, total))) => {
                let is_inline_safe = asset.mime.starts_with("image/")
                    || asset.mime.starts_with("audio/")
                    || asset.mime.starts_with("video/");
                let disp_hdr = if is_inline_safe {
                    ""
                } else {
                    "Content-Disposition: attachment\r\n"
                };
                let media_sec_hdr = "Content-Security-Policy: sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'none'; script-src 'none'\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n";
                if let Some(ref rng) = range_header {
                    let parsed_range = rng.trim().strip_prefix("bytes=").and_then(|spec| {
                        let first = spec.split(',').next()?.trim();
                        let (s_str, e_str) = first.split_once('-')?;
                        let s_trim = s_str.trim();
                        let e_trim = e_str.trim();
                        if total == 0 {
                            return None;
                        }
                        if s_trim.is_empty() {
                            // Suffix range: bytes=-N
                            let suffix = e_trim.parse::<u64>().ok()?;
                            if suffix == 0 {
                                return None;
                            }
                            let start = total.saturating_sub(suffix);
                            Some((start, total - 1))
                        } else {
                            let start = s_trim.parse::<u64>().ok()?;
                            let end = if e_trim.is_empty() {
                                total - 1
                            } else {
                                e_trim.parse::<u64>().ok()?.min(total - 1)
                            };
                            if start <= end && start < total {
                                Some((start, end))
                            } else {
                                None
                            }
                        }
                    });
                    match parsed_range {
                        Some((start, end)) => {
                            let slice_len = end - start + 1;
                            if file.seek(SeekFrom::Start(start)).is_ok() {
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {slice_len}\r\nCache-Control: public, max-age=31536000, immutable\r\nX-Content-Type-Options: nosniff\r\n{media_sec_hdr}{disp_hdr}Connection: close\r\n\r\n",
                                    asset.mime
                                );
                                stream.write_all(hdr.as_bytes())?;
                                let mut limited = file.take(slice_len);
                                io::copy(&mut limited, &mut stream)?;
                                return stream.flush();
                            }
                        }
                        None => {
                            let hdr = format!(
                                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
                            );
                            stream.write_all(hdr.as_bytes())?;
                            return stream.flush();
                        }
                    }
                }
                let etag = format!("W/\"{}-{}-{}\"", asset.id, total, asset.created_at_epoch_sec);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nAccept-Ranges: bytes\r\nContent-Length: {total}\r\nETag: {etag}\r\nCache-Control: public, max-age=31536000, immutable\r\nX-Content-Type-Options: nosniff\r\n{media_sec_hdr}{disp_hdr}Connection: close\r\n\r\n",
                    asset.mime
                );
                stream.write_all(hdr.as_bytes())?;
                io::copy(&mut file, &mut stream)?;
                stream.flush()
            }
            _ => write_text(&mut stream, 404, "text/plain; charset=utf-8", "404 Media Not Found", true, None),
        };
    }

    // 2.5. Built-in Streamable HTTP MCP Endpoint (/mcp)
    if path == "/mcp" || path == "/mcp/" {
        if !cfg.mcp_enabled {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32000, "message": "MCP endpoint is disabled on this server (ZEEML_CMS_MCP_ENABLED=false)." }
            })
            .to_string();
            return write_text(&mut stream, 404, "application/json; charset=utf-8", &payload, true, None);
        }
        if method == "OPTIONS" {
            let hdr = "HTTP/1.1 204 No Content\r\nAllow: POST, OPTIONS\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version\r\nX-Robots-Tag: noindex, nofollow\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(hdr.as_bytes())?;
            return stream.flush();
        }
        if method != "POST" {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32000, "message": "Method Not Allowed: use POST /mcp with application/json." }
            })
            .to_string();
            let hdr = format!(
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST, OPTIONS\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Robots-Tag: noindex, nofollow\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            stream.write_all(hdr.as_bytes())?;
            stream.write_all(payload.as_bytes())?;
            return stream.flush();
        }
        let mcp_cookie_auth =
            extract_cookie(cookie_header.as_deref(), SESSION_COOKIE_NAME).is_some()
                && auth_header.is_none();
        if !is_same_origin_csrf_safe_ext(
            origin_header.as_deref(),
            referer_header.as_deref(),
            sec_fetch_site_header.as_deref(),
            host_header.as_deref(),
            mcp_cookie_auth,
        ) {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32001, "message": "Forbidden: cross-origin MCP request blocked (CSRF guard)." }
            })
            .to_string();
            return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
        }

        let identity = resolve_identity(
            cfg,
            &storage,
            auth_header.as_deref(),
            cookie_header.as_deref(),
        );
        let has_admin = storage.has_admin_users().unwrap_or(false);
        let auth_enforced = has_admin || cfg.api_token.is_some() || cfg.is_prod;
        match &identity {
            AuthIdentity::TransferToken(_) => {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32001, "message": "Forbidden: transfer tokens cannot access MCP endpoints." }
                })
                .to_string();
                return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
            }
            AuthIdentity::Anonymous if auth_enforced => {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32001, "message": "Unauthorized: provide a valid Bearer API token to call /mcp." }
                })
                .to_string();
                let hdr = format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"zeeml-cms-mcp\"\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nX-Robots-Tag: noindex, nofollow\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(hdr.as_bytes())?;
                stream.write_all(payload.as_bytes())?;
                return stream.flush();
            }
            _ => {}
        }

        let mcp_body_cap: usize = match &identity {
            AuthIdentity::EnvMasterToken => 8 * 1024 * 1024,
            AuthIdentity::AdminSession(u) if u.role == "super_admin" => 8 * 1024 * 1024,
            AuthIdentity::ScopedToken(t)
                if t.scope == "full_access"
                    || t.permissions.iter().any(|p| p == "settings:write") =>
            {
                8 * 1024 * 1024
            }
            _ => 256 * 1024,
        };
        if content_length > mcp_body_cap {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": format!("Payload Too Large: MCP request exceeds {mcp_body_cap} bytes") }
            })
            .to_string();
            return write_text(&mut stream, 413, "application/json; charset=utf-8", &payload, true, None);
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }
        if cfg.ai_sidecar_url.is_some() {
            let ai_sock_timeout = Duration::from_secs(cfg.ai_timeout_secs + 10);
            let _ = stream.set_read_timeout(Some(ai_sock_timeout));
            let _ = stream.set_write_timeout(Some(ai_sock_timeout));
        }

        return match crate::mcp::handle_jsonrpc_bytes(&body, cfg, &storage, &identity) {
            Some(resp_json) => write_text(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                &resp_json,
                true,
                None,
            ),
            None => {
                let hdr = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nX-Robots-Tag: noindex, nofollow\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
                stream.write_all(hdr.as_bytes())?;
                stream.flush()
            }
        };
    }

    // 3. Headless & Admin REST API (/api/v1/*)
    if path.starts_with("/api/v1/") {
        let is_public_form = method == "POST" && path == "/api/v1/forms/submit";
        let is_public_auth = path == "/api/v1/auth/status"
            || (method == "POST"
                && matches!(
                    path,
                    "/api/v1/auth/setup" | "/api/v1/auth/login" | "/api/v1/auth/logout"
                ));
        let is_write = matches!(method, "POST" | "PUT" | "DELETE");
        let has_session_cookie =
            extract_cookie(cookie_header.as_deref(), SESSION_COOKIE_NAME).is_some()
                && auth_header.is_none();
        if is_write
            && !is_public_form
            && !is_same_origin_csrf_safe_ext(
                origin_header.as_deref(),
                referer_header.as_deref(),
                sec_fetch_site_header.as_deref(),
                host_header.as_deref(),
                has_session_cookie,
            )
        {
            let payload = json!({ "status": "error", "error": "Forbidden: cross-origin write blocked (CSRF guard)" }).to_string();
            return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
        }

        let identity = resolve_identity(
            cfg,
            &storage,
            auth_header.as_deref(),
            cookie_header.as_deref(),
        );
        if !is_public_auth
            && auth_header
                .as_deref()
                .map(|h| !h.trim().is_empty())
                .unwrap_or(false)
            && matches!(identity, AuthIdentity::Anonymous)
        {
            let payload = json!({
                "status": "error",
                "error": "Unauthorized: invalid or revoked Authorization token"
            })
            .to_string();
            return write_text(&mut stream, 401, "application/json; charset=utf-8", &payload, true, None);
        }
        let has_admin = storage.has_admin_users().unwrap_or(false);
        let auth_enforced = has_admin || cfg.api_token.is_some() || cfg.is_prod;

        if !is_public_form && !is_public_auth {
            let needs_auth = is_write || is_sensitive_admin_get(path);
            match &identity {
                AuthIdentity::EnvMasterToken => {}
                AuthIdentity::AdminSession(user) => {
                    if !role_allows(&user.role, method, path) {
                        let payload = json!({
                            "status": "error",
                            "error": format!("Forbidden: role '{}' does not permit {} {}", user.role, method, path)
                        })
                        .to_string();
                        return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
                    }
                }
                AuthIdentity::ScopedToken(tok) => {
                    if !token_allows(tok, method, path) {
                        let payload = json!({
                            "status": "error",
                            "error": format!("Forbidden: API token scope '{}' does not permit {} {}", tok.scope, method, path)
                        })
                        .to_string();
                        return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
                    }
                }
                AuthIdentity::TransferToken(tr) => {
                    let allowed = (method == "GET"
                        && path == "/api/v1/transfer/pull"
                        && matches!(tr.scope.as_str(), "pull" | "full"))
                        || (method == "POST"
                            && path == "/api/v1/transfer/push"
                            && matches!(tr.scope.as_str(), "push" | "full"));
                    if !allowed {
                        let payload = json!({
                            "status": "error",
                            "error": format!("Forbidden: Transfer token scope '{}' only permits transfer sync endpoints", tr.scope)
                        })
                        .to_string();
                        return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
                    }
                }
                AuthIdentity::Anonymous => {
                    let is_loopback_peer = socket_ip.map(|ip| ip.is_loopback()).unwrap_or(false);
                    if needs_auth && auth_enforced {
                        let payload = json!({ "status": "error", "error": "Unauthorized: sign in or provide a valid Bearer API token" }).to_string();
                        return write_text(&mut stream, 401, "application/json; charset=utf-8", &payload, true, None);
                    }
                    if auth_enforced || !is_loopback_peer {
                        let policy = storage.get_public_api_policy().unwrap_or_default();
                        if !public_policy_allows_anonymous(&policy, method, path) {
                            let payload = json!({ "status": "error", "error": "Unauthorized: public anonymous access to this endpoint is disabled by Public API Permissions policy" }).to_string();
                            return write_text(&mut stream, 401, "application/json; charset=utf-8", &payload, true, None);
                        }
                    }
                }
            }
        } else if is_public_form && matches!(identity, AuthIdentity::Anonymous) {
            let policy = storage.get_public_api_policy().unwrap_or_default();
            if !policy.forms_submit {
                let payload = json!({ "status": "error", "error": "Forbidden: public form submissions are disabled by policy" }).to_string();
                return write_text(&mut stream, 403, "application/json; charset=utf-8", &payload, true, None);
            }
        }

        // Enforce strict body cap AFTER auth/CSRF checks (prevents unauthenticated memory exhaustion)
        let body_cap: usize = if path.starts_with("/api/v1/media") {
            70 * 1024 * 1024 // Accommodates 50 MB Base64-encoded video uploads
        } else if path.starts_with("/api/v1/migrate/") {
            32 * 1024 * 1024 // Accommodates large WXR XML / Ghost JSON / CSV migration exports
        } else if is_public_auth || is_public_form {
            256 * 1024 // 256 KB cap for unauthenticated auth/form endpoints
        } else {
            8 * 1024 * 1024
        };
        if content_length > body_cap {
            let payload = json!({
                "status": "error",
                "error": format!("Payload Too Large: request exceeds {body_cap} byte limit")
            })
            .to_string();
            return write_text(&mut stream, 413, "application/json; charset=utf-8", &payload, true, None);
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }

        if path.starts_with("/api/v1/ai/") {
            let ai_sock_timeout = Duration::from_secs(cfg.tts_timeout_secs.max(cfg.ai_timeout_secs) + 10);
            let _ = stream.set_read_timeout(Some(ai_sock_timeout));
            let _ = stream.set_write_timeout(Some(ai_sock_timeout));
        } else if path.starts_with("/api/v1/migrate/") {
            let mig_timeout = Duration::from_secs(120);
            let _ = stream.set_read_timeout(Some(mig_timeout));
            let _ = stream.set_write_timeout(Some(mig_timeout));
        }

        return handle_api(
            method,
            path,
            &query,
            &body,
            cfg,
            storage,
            &identity,
            cookie_header.as_deref(),
            content_type_header.as_deref(),
            &peer_ip,
            &mut stream,
        );
    }

    // 4. Discovery routes: robots.txt, sitemap.xml, llms.txt, rss.xml, and /<indexnow_key>.txt
    if method == "GET" && path.ends_with(".txt") && path.len() > 5 {
        let integrations = storage.get_integrations().unwrap_or_default();
        if let Some(ref key) = integrations.indexnow_key {
            let expected = format!("/{}.txt", key.trim());
            if path == expected {
                return write_cached_text(&mut stream, "text/plain; charset=utf-8", key.trim(), &if_none_match, false);
            }
        }
    }
    if method == "GET" && path == "/robots.txt" {
        let layout = storage.get_site_layout().unwrap_or_default();
        let robots = if !layout.custom_robots_txt.trim().is_empty() {
            layout.custom_robots_txt
        } else {
            format!(
                "User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nSitemap: {}/sitemap.xml\n",
                cfg.site_url.trim_end_matches('/')
            )
        };
        return write_cached_text(&mut stream, "text/plain; charset=utf-8", &robots, &if_none_match, false);
    }
    if method == "GET" && path == "/sitemap.xml" {
        let entries = storage.list_entries().unwrap_or_default();
        let xml = render_sitemap_xml(&cfg.site_url, &entries);
        return write_cached_text(&mut stream, "application/xml; charset=utf-8", &xml, &if_none_match, false);
    }
    if method == "GET" && path == "/llms.txt" {
        let entries = storage.list_entries().unwrap_or_default();
        let txt = render_llms_txt(&cfg.site_url, &cfg.site_name, &entries);
        return write_cached_text(&mut stream, "text/markdown; charset=utf-8", &txt, &if_none_match, false);
    }
    if method == "GET" && path == "/llms-full.txt" {
        let entries = storage.list_entries().unwrap_or_default();
        let txt = render_llms_full_txt(&cfg.site_url, &cfg.site_name, &entries);
        return write_cached_text(&mut stream, "text/markdown; charset=utf-8", &txt, &if_none_match, false);
    }
    if matches!(method, "GET" | "HEAD") && path == "/llms-txt" {
        let hdr = "HTTP/1.1 301 Moved Permanently\r\nLocation: /llms.txt\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(hdr.as_bytes())?;
        return stream.flush();
    }
    if method == "GET" && path == "/rss.xml" {
        let entries = storage.list_entries().unwrap_or_default();
        let xml = render_rss_xml(&cfg.site_url, &cfg.site_name, &entries);
        return write_cached_text(&mut stream, "application/rss+xml; charset=utf-8", &xml, &if_none_match, false);
    }

    // 5. Redirect rules (301/302/410) before SSR lookup
    if method == "GET" {
        if let Ok(Some(rule)) = storage.get_redirect(path) {
            record_bot_hit(
                &storage,
                &user_agent,
                &peer_ip,
                path,
                rule.status_code,
                method,
                0,
                req_started.elapsed().as_millis() as u32,
                cf_cache_status_header.as_deref().unwrap_or("ORIGIN"),
            );
            if rule.status_code == 410 {
                return write_text(&mut stream, 410, "text/plain; charset=utf-8", "410 Gone", true, None);
            }
            let safe_loc: String = rule
                .to_path
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                .collect();
            let reason = if rule.status_code == 301 { "Moved Permanently" } else { "Found" };
            let hdr = format!(
                "HTTP/1.1 {} {reason}\r\nLocation: {safe_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                rule.status_code
            );
            stream.write_all(hdr.as_bytes())?;
            return stream.flush();
        }
    }

    // 6. Dual-Mode Public SSR HTML & .md Twin Routes
    let is_md = path.ends_with(".md");
    let lookup_slug = if path == "/index.md" {
        "/"
    } else if is_md {
        path.trim_end_matches(".md")
    } else {
        path
    };

    let status_code;
    let response_bytes: u64;
    let resp = match storage.get_entry_by_slug(lookup_slug) {
        Ok(Some(entry)) if entry.status == EntryStatus::Published => {
            status_code = 200;
            if is_md {
                let md = render_entry_markdown(&entry);
                response_bytes = md.len() as u64;
                write_cached_text(&mut stream, "text/markdown; charset=utf-8", &md, &if_none_match, false)
            } else {
                let theme = storage.get_theme().unwrap_or_default();
                let layout = storage.get_site_layout().unwrap_or_default();
                let integrations = storage.get_integrations().unwrap_or_default();
                let shell = storage.get_custom_theme_shell().unwrap_or_default();
                let all_entries = storage.list_entries().unwrap_or_default();
                let schemas = storage.list_schemas().unwrap_or_default();
                let custom_page_tpls = storage.list_page_templates().unwrap_or_default();
                let eff_tpl = resolve_effective_template(&entry, &schemas, &custom_page_tpls);
                let submitted_form = query
                    .get("submitted")
                    .map(|s| s.as_str())
                    .filter(|s| !s.is_empty());
                let html = render_document_html_with_template_and_state(
                    &cfg.site_url,
                    &cfg.site_name,
                    &entry,
                    &theme,
                    &layout,
                    &integrations,
                    &all_entries,
                    &shell,
                    &eff_tpl,
                    submitted_form,
                );
                response_bytes = html.len() as u64;
                if submitted_form.is_some() {
                    write_bytes_with_headers(
                        &mut stream,
                        200,
                        "text/html; charset=utf-8",
                        html.as_bytes(),
                        false,
                        Some("no-store"),
                        None,
                        None,
                        None,
                    )
                } else {
                    write_cached_text(&mut stream, "text/html; charset=utf-8", &html, &if_none_match, false)
                }
            }
        }
        _ => {
            let mut auto_redirect: Option<String> = None;
            if matches!(method, "GET" | "HEAD") {
                if path != "/index.md" && path.ends_with("/index.md") {
                    let stripped = path.trim_end_matches("/index.md");
                    if !stripped.is_empty() && !stripped.contains('\r') && !stripped.contains('\n') {
                        if let Ok(Some(e)) = storage.get_entry_by_slug(stripped) {
                            if e.status == EntryStatus::Published {
                                auto_redirect = Some(format!("{stripped}.md"));
                            }
                        }
                    }
                } else if path.len() > 1 && path.ends_with('/') {
                    let trimmed = path.trim_end_matches('/');
                    if !trimmed.is_empty()
                        && !trimmed.starts_with("//")
                        && !trimmed.contains('\r')
                        && !trimmed.contains('\n')
                    {
                        if let Ok(Some(e)) = storage.get_entry_by_slug(trimmed) {
                            if e.status == EntryStatus::Published {
                                auto_redirect = Some(trimmed.to_string());
                            }
                        }
                    }
                }
            }
            if let Some(target_loc) = auto_redirect {
                let safe_loc: String = target_loc
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                status_code = 301;
                response_bytes = 0;
                let hdr = format!(
                    "HTTP/1.1 301 Moved Permanently\r\nLocation: {safe_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(hdr.as_bytes()).and_then(|_| stream.flush())
            } else {
                status_code = 404;
                response_bytes = 13;
                write_text(&mut stream, 404, "text/plain; charset=utf-8", "404 Not Found", true, None)
            }
        }
    };

    record_bot_hit(
        &storage,
        &user_agent,
        &peer_ip,
        path,
        status_code,
        method,
        response_bytes,
        req_started.elapsed().as_millis() as u32,
        cf_cache_status_header.as_deref().unwrap_or("ORIGIN"),
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn record_bot_hit(
    storage: &CmsStorage,
    user_agent: &str,
    peer_ip: &str,
    path: &str,
    status: u16,
    method: &str,
    bytes_sent: u64,
    ttfb_ms: u32,
    cache_status: &str,
) {
    if let Some(ev) = build_crawl_event_rich(
        peer_ip,
        user_agent,
        path,
        status,
        "live_middleware",
        method,
        bytes_sent,
        ttfb_ms,
        cache_status,
        None,
    ) {
        let _ = storage.record_crawl_event(&ev);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_api(
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    body: &[u8],
    cfg: &CmsConfig,
    storage: Arc<CmsStorage>,
    identity: &AuthIdentity,
    cookie_header: Option<&str>,
    content_type_header: Option<&str>,
    peer_ip: &str,
    stream: &mut TcpStream,
) -> Result<(), std::io::Error> {
    match (method, path) {
        ("GET", "/api/v1/auth/status") => {
            let has_admin = storage.has_admin_users().unwrap_or(false);
            let (authenticated, auth_type, user) = match identity {
                AuthIdentity::AdminSession(u) => (true, "session", Some(u.clone())),
                AuthIdentity::EnvMasterToken => (true, "env_token", None),
                AuthIdentity::ScopedToken(_) => (true, "api_token", None),
                AuthIdentity::TransferToken(_) => (true, "transfer_token", None),
                AuthIdentity::Anonymous => (false, "none", None),
            };
            let payload = json!({
                "status": "ok",
                "has_admin": has_admin,
                "authenticated": authenticated,
                "auth_type": auth_type,
                "user": user,
                "env_mode": if cfg.is_prod { "production" } else { "development" },
                "env_token_configured": cfg.api_token.is_some()
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/auth/setup") => {
            if storage.has_admin_users().unwrap_or(false) {
                return write_text(
                    stream,
                    409,
                    "application/json; charset=utf-8",
                    r#"{"status":"error","error":"Admin account already configured. Please sign in."}"#,
                    true,
                    None,
                );
            }
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
            let email = v.get("email").and_then(|s| s.as_str()).unwrap_or("");
            let password = v.get("password").and_then(|s| s.as_str()).unwrap_or("");
            match storage.create_first_admin(name, email, password) {
                Ok(user) => match storage.create_session(&user, SESSION_TTL_SECS) {
                    Ok((raw_sess, _)) => {
                        let cookie = build_session_cookie(&raw_sess, SESSION_TTL_SECS, cfg.is_prod);
                        let payload = json!({ "status": "ok", "user": AdminUserPublic::from(&user) }).to_string();
                        write_text_with_cookie(stream, 200, "application/json; charset=utf-8", &payload, true, Some(&cookie))
                    }
                    Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                },
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/auth/login") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let email = v.get("email").and_then(|s| s.as_str()).unwrap_or("");
            let password = v.get("password").and_then(|s| s.as_str()).unwrap_or("");
            let norm_email = email.trim().to_ascii_lowercase();
            let pair_key = format!("pair:{peer_ip}:{norm_email}");
            let ip_key = format!("ip:{peer_ip}");
            let checks = [
                (pair_key.as_str(), LOGIN_MAX_FAILURES_PER_PAIR),
                (ip_key.as_str(), LOGIN_MAX_FAILURES_PER_IP),
            ];
            if let Some(retry_after) = login_limiter().check_locked(&checks) {
                let payload = json!({
                    "status": "error",
                    "error": format!("Too many failed login attempts. Try again in {retry_after} seconds."),
                    "retry_after_secs": retry_after
                })
                .to_string();
                let hdr = format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nRetry-After: {retry_after}\r\nX-Robots-Tag: noindex, nofollow\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                stream.write_all(hdr.as_bytes())?;
                stream.write_all(payload.as_bytes())?;
                return stream.flush();
            }
            match storage.authenticate_admin(email, password) {
                Ok(Some(user)) => {
                    login_limiter().clear_key(&pair_key);
                    match storage.create_session(&user, SESSION_TTL_SECS) {
                        Ok((raw_sess, _)) => {
                            let cookie = build_session_cookie(&raw_sess, SESSION_TTL_SECS, cfg.is_prod);
                            let payload = json!({ "status": "ok", "user": AdminUserPublic::from(&user) }).to_string();
                            write_text_with_cookie(stream, 200, "application/json; charset=utf-8", &payload, true, Some(&cookie))
                        }
                        Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                    }
                }
                Ok(None) => {
                    login_limiter().record_failure(&[pair_key.as_str(), ip_key.as_str()]);
                    write_text(stream, 401, "application/json; charset=utf-8", r#"{"status":"error","error":"Invalid email or password"}"#, true, None)
                }
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/auth/logout") => {
            if let Some(raw_cookie) = extract_cookie(cookie_header, SESSION_COOKIE_NAME) {
                let _ = storage.delete_session(&raw_cookie);
            }
            let clear_cookie = build_session_cookie("", 0, cfg.is_prod);
            write_text_with_cookie(
                stream,
                200,
                "application/json; charset=utf-8",
                r#"{"status":"ok","signed_out":true}"#,
                true,
                Some(&clear_cookie),
            )
        }
        ("GET", "/api/v1/tokens") => {
            let tokens = storage.list_api_tokens().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "tokens": tokens }).to_string(), true, None)
        }
        ("POST", "/api/v1/tokens") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
            let description = v.get("description").and_then(|s| s.as_str()).unwrap_or("");
            let scope = v.get("scope").and_then(|s| s.as_str()).unwrap_or("read_only");
            let permissions: Vec<String> = v
                .get("permissions")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let ttl_days = v.get("ttl_days").and_then(|n| n.as_u64());
            match storage.create_api_token(name, description, scope, permissions, ttl_days) {
                Ok((view, plain_token)) => write_text(
                    stream,
                    200,
                    "application/json; charset=utf-8",
                    &json!({ "status": "ok", "token": view, "plain_token": plain_token }).to_string(),
                    true,
                    None,
                ),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("DELETE", "/api/v1/tokens") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_api_token(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/users") => {
            let users = storage.list_admin_users().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "users": users }).to_string(), true, None)
        }
        ("POST", "/api/v1/users") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
            let email = v.get("email").and_then(|s| s.as_str()).unwrap_or("");
            let password = v.get("password").and_then(|s| s.as_str()).unwrap_or("");
            let role = v.get("role").and_then(|s| s.as_str()).unwrap_or("author");
            match storage.create_admin_user(name, email, password, role) {
                Ok(u) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "user": AdminUserPublic::from(&u) }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/users/role") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let email = v.get("email").and_then(|s| s.as_str()).unwrap_or("");
            let role = v.get("role").and_then(|s| s.as_str()).unwrap_or("");
            match storage.update_admin_role(email, role) {
                Ok(u) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "user": u }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("DELETE", "/api/v1/users") => {
            let email = query.get("email").map(|s| s.as_str()).unwrap_or("");
            match storage.delete_admin_user(email) {
                Ok(deleted) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/auth/me/password") => {
            let AuthIdentity::AdminSession(user) = identity else {
                return write_text(stream, 401, "application/json; charset=utf-8", r#"{"status":"error","error":"Sign in with an admin account to change password"}"#, true, None);
            };
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let cur = v.get("current_password").and_then(|s| s.as_str()).unwrap_or("");
            let next = v.get("new_password").and_then(|s| s.as_str()).unwrap_or("");
            match storage.change_admin_password(&user.email, cur, next) {
                Ok(_) => {
                    let keep_hash = extract_cookie(cookie_header, SESSION_COOKIE_NAME)
                        .map(|t| crate::crypto::sha256_hex(t.as_bytes()));
                    let _ = storage.revoke_sessions_for_email(&user.email, keep_hash.as_deref());
                    log_audit(
                        &storage,
                        identity,
                        "auth.password_change",
                        &user.email,
                        "other_sessions_revoked",
                    );
                    write_text(stream, 200, "application/json; charset=utf-8", r#"{"status":"ok","password_updated":true}"#, true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/schemas") => {
            let schemas = storage.list_schemas().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "schemas": schemas }).to_string(), true, None)
        }
        ("POST", "/api/v1/schemas") => match serde_json::from_slice::<ContentTypeSchema>(body) {
            Ok(schema) => match storage.put_schema(&schema) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "schema": schema }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid schema JSON: {e}") }).to_string(), true, None),
        },
        ("DELETE", "/api/v1/schemas") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_schema(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/components") => {
            let components = storage.list_components().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "components": components }).to_string(), true, None)
        }
        ("POST", "/api/v1/components") => match serde_json::from_slice::<ComponentSchema>(body) {
            Ok(comp) => match storage.put_component(&comp) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "component": comp }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid component JSON: {e}") }).to_string(), true, None),
        },
        ("DELETE", "/api/v1/components") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_component(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/settings/public-permissions") => {
            let policy = storage.get_public_api_policy().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "policy": policy }).to_string(), true, None)
        }
        ("POST", "/api/v1/settings/public-permissions") => match serde_json::from_slice::<PublicApiPolicy>(body) {
            Ok(policy) => match storage.set_public_api_policy(&policy) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "policy": policy }).to_string(), true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid policy JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/settings/smtp") => {
            let mut smtp = storage.get_smtp_config().unwrap_or_default();
            let has_password = !smtp.password.is_empty();
            smtp.password = String::new();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "smtp": smtp, "has_password": has_password }).to_string(), true, None)
        }
        ("POST", "/api/v1/settings/smtp") => match serde_json::from_slice::<SmtpConfig>(body) {
            Ok(smtp) => match storage.set_smtp_config(&smtp) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", r#"{"status":"ok"}"#, true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid SMTP JSON: {e}") }).to_string(), true, None),
        },
        ("POST", "/api/v1/settings/smtp/test") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let to = v.get("to").and_then(|s| s.as_str()).unwrap_or("").trim();
            let smtp = storage.get_smtp_config().unwrap_or_default();
            match send_smtp_email(
                &smtp,
                to,
                &format!("[{}] Test Email Delivery", cfg.site_name),
                "This is a test email sent from ZeeML CMS pure-Rust SMTP transport.",
                false,
            ) {
                Ok((latency_ms, banner)) => write_text(
                    stream,
                    200,
                    "application/json; charset=utf-8",
                    &json!({ "status": "ok", "latency_ms": latency_ms, "server_banner": banner }).to_string(),
                    true,
                    None,
                ),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/audit-logs") => {
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let logs = storage.list_audit_logs(limit).unwrap_or_default();
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "logs": logs }).to_string(),
                true,
                None,
            )
        }
        ("GET", "/api/v1/transfer-tokens") => {
            let tokens = storage.list_transfer_tokens().unwrap_or_default();
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "tokens": tokens }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/transfer-tokens") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let name = v.get("name").and_then(|s| s.as_str()).unwrap_or("");
            let description = v.get("description").and_then(|s| s.as_str()).unwrap_or("");
            let scope = v.get("scope").and_then(|s| s.as_str()).unwrap_or("pull");
            let ttl_days = v.get("ttl_days").and_then(|n| n.as_u64());
            match storage.create_transfer_token(name, description, scope, ttl_days) {
                Ok((view, plain_token)) => {
                    log_audit(&storage, identity, "transfer_token.create", &view.name, &format!("scope={}", view.scope));
                    write_text(
                        stream,
                        200,
                        "application/json; charset=utf-8",
                        &json!({ "status": "ok", "token": view, "plain_token": plain_token }).to_string(),
                        true,
                        None,
                    )
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("DELETE", "/api/v1/transfer-tokens") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_transfer_token(id).unwrap_or(false);
            if deleted {
                log_audit(&storage, identity, "transfer_token.revoke", id, "Revoked transfer token");
            }
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/transfer/pull") => {
            log_audit(&storage, identity, "transfer.pull", "bundle", "Exported cross-environment transfer bundle");
            let payload = json!({
                "status": "ok",
                "format": "zeeml-cms-transfer-v1",
                "exported_at": now_iso_utc(),
                "entries": storage.list_entries().unwrap_or_default(),
                "schemas": storage.list_schemas().unwrap_or_default(),
                "components": storage.list_components().unwrap_or_default(),
                "theme": storage.get_theme().unwrap_or_default(),
                "layout": storage.get_site_layout().unwrap_or_default(),
                "redirects": storage.list_redirects().unwrap_or_default(),
                "custom_templates": storage.list_custom_templates().unwrap_or_default()
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/transfer/push") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let mut imported_entries = 0usize;
            let mut imported_schemas = 0usize;
            let mut imported_components = 0usize;
            let mut imported_redirects = 0usize;
            let mut imported_templates = 0usize;

            if let Some(arr) = v.get("components").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Ok(c) = serde_json::from_value::<ComponentSchema>(item.clone()) {
                        if storage.put_component(&c).is_ok() {
                            imported_components += 1;
                        }
                    }
                }
            }
            if let Some(arr) = v.get("schemas").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Ok(sc) = serde_json::from_value::<ContentTypeSchema>(item.clone()) {
                        if storage.put_schema(&sc).is_ok() {
                            imported_schemas += 1;
                        }
                    }
                }
            }
            let mut rejected_entries = 0usize;
            let all_schemas = storage.list_schemas().unwrap_or_default();
            let all_components = storage.list_components().unwrap_or_default();
            let mut existing_entries = storage.list_entries().unwrap_or_default();
            if let Some(arr) = v.get("entries").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Ok(e) = serde_json::from_value::<ContentEntry>(item.clone()) {
                        let schema_ok = match all_schemas.iter().find(|s| s.id == e.collection) {
                            Some(sc) => validate_entry_against_schema_with_components(&e, sc, &existing_entries, &all_components).is_ok(),
                            None => true,
                        };
                        if validate_entry(&e).is_ok() && schema_ok && storage.put_entry(&e).is_ok() {
                            imported_entries += 1;
                            existing_entries.retain(|ex| ex.slug != e.slug);
                            existing_entries.push(e);
                        } else {
                            rejected_entries += 1;
                        }
                    } else {
                        rejected_entries += 1;
                    }
                }
            }
            if let Some(theme_val) = v.get("theme") {
                if let Ok(t) = serde_json::from_value::<ThemeTokens>(theme_val.clone()) {
                    let _ = storage.set_theme(&t);
                }
            }
            if let Some(layout_val) = v.get("layout") {
                if let Ok(l) = serde_json::from_value::<SiteLayout>(layout_val.clone()) {
                    if validate_site_layout(&l).is_ok() {
                        let _ = storage.set_site_layout(&l);
                    }
                }
            }
            if let Some(arr) = v.get("redirects").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Ok(r) = serde_json::from_value::<RedirectRule>(item.clone()) {
                        if storage.put_redirect(&r).is_ok() {
                            imported_redirects += 1;
                        }
                    }
                }
            }
            if let Some(arr) = v.get("custom_templates").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Ok(t) = serde_json::from_value::<StarterTemplate>(item.clone()) {
                        if storage.put_custom_template(&t).is_ok() {
                            imported_templates += 1;
                        }
                    }
                }
            }
            let summary = format!(
                "entries={imported_entries}, schemas={imported_schemas}, components={imported_components}, redirects={imported_redirects}, templates={imported_templates}"
            );
            log_audit(&storage, identity, "transfer.push", "bundle", &summary);
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({
                    "status": "ok",
                    "imported": {
                        "entries": imported_entries,
                        "rejected_entries": rejected_entries,
                        "schemas": imported_schemas,
                        "components": imported_components,
                        "redirects": imported_redirects,
                        "custom_templates": imported_templates
                    }
                })
                .to_string(),
                true,
                None,
            )
        }
        ("GET", "/api/v1/settings/branding") => {
            let branding = storage.get_admin_branding().unwrap_or_default();
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "branding": branding }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/settings/branding") => match serde_json::from_slice::<AdminBranding>(body) {
            Ok(branding) => match storage.set_admin_branding(&branding) {
                Ok(_) => {
                    log_audit(&storage, identity, "branding.update", "admin_branding", &branding.app_title);
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "branding": branding }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid branding JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/system/upgrades/status") => {
            let upg_cfg = storage.get_upgrade_settings().unwrap_or_default();
            let db_schema_ver = storage
                .get_db_schema_version()
                .unwrap_or(crate::updater::CURRENT_DB_SCHEMA_VERSION);
            let snapshots = crate::updater::list_snapshots(&cfg.data_dir);
            let pubkey = cfg
                .update_pubkey_hex
                .as_deref()
                .unwrap_or(crate::updater::DEFAULT_RELEASE_PUBKEY_HEX);
            let latest_release = upg_cfg
                .cached_manifest
                .as_ref()
                .and_then(|m| crate::updater::verify_manifest_signature(m, pubkey).ok())
                .and_then(|p| p.channels.get(&upg_cfg.channel).cloned());
            let upgrade_available = latest_release
                .as_ref()
                .map(|r| crate::updater::is_newer_version(crate::updater::CURRENT_CMS_VERSION, &r.version))
                .unwrap_or(false);
            let pending_disk = crate::updater::active_pending_upgrade(&cfg.data_dir);
            let pending_restart_version = get_pending_restart_version()
                .or_else(|| pending_disk.as_ref().map(|p| p.to_version.clone()));
            let payload = json!({
                "status": "ok",
                "active_version": crate::updater::CURRENT_CMS_VERSION,
                "db_schema_version": db_schema_ver,
                "runtime_mode": crate::updater::detect_runtime_mode(),
                "platform_key": crate::updater::current_platform_key(),
                "manifest_url": cfg.update_manifest_url,
                "channel": upg_cfg.channel,
                "check_mode": upg_cfg.check_mode,
                "last_checked_epoch": upg_cfg.last_checked_epoch,
                "upgrade_available": upgrade_available,
                "pending_restart_version": pending_restart_version,
                "pending_upgrade": pending_disk,
                "latest_release": latest_release,
                "snapshots": snapshots
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/system/upgrades/settings") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let mut upg_cfg = storage.get_upgrade_settings().unwrap_or_default();
            if let Some(ch) = v.get("channel").and_then(|s| s.as_str()) {
                if matches!(ch, "stable" | "beta") {
                    upg_cfg.channel = ch.to_string();
                } else {
                    return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Channel must be 'stable' or 'beta'"}"#, true, None);
                }
            }
            if let Some(cm) = v.get("check_mode").and_then(|s| s.as_str()) {
                if matches!(cm, "manual" | "daily") {
                    upg_cfg.check_mode = cm.to_string();
                } else {
                    return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Check mode must be 'manual' or 'daily'"}"#, true, None);
                }
            }
            match storage.set_upgrade_settings(&upg_cfg) {
                Ok(_) => {
                    log_audit(&storage, identity, "upgrades.settings", "system", &format!("channel={}, check_mode={}", upg_cfg.channel, upg_cfg.check_mode));
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "channel": upg_cfg.channel, "check_mode": upg_cfg.check_mode }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/system/upgrades/check") => {
            let mut upg_cfg = storage.get_upgrade_settings().unwrap_or_default();
            let pubkey = cfg
                .update_pubkey_hex
                .as_deref()
                .unwrap_or(crate::updater::DEFAULT_RELEASE_PUBKEY_HEX);
            match crate::updater::fetch_and_verify_manifest(&cfg.update_manifest_url, pubkey, cfg.is_prod) {
                Ok((signed, payload)) => {
                    upg_cfg.last_checked_epoch = Some(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                    );
                    upg_cfg.cached_manifest = Some(signed);
                    let _ = storage.set_upgrade_settings(&upg_cfg);
                    let latest_release = payload.channels.get(&upg_cfg.channel).cloned();
                    let upgrade_available = latest_release
                        .as_ref()
                        .map(|r| crate::updater::is_newer_version(crate::updater::CURRENT_CMS_VERSION, &r.version))
                        .unwrap_or(false);
                    log_audit(&storage, identity, "upgrades.check", &upg_cfg.channel, if upgrade_available { "update_available" } else { "up_to_date" });
                    write_text(
                        stream,
                        200,
                        "application/json; charset=utf-8",
                        &json!({
                            "status": "ok",
                            "signature_verified": true,
                            "active_version": crate::updater::CURRENT_CMS_VERSION,
                            "upgrade_available": upgrade_available,
                            "latest_release": latest_release
                        })
                        .to_string(),
                        true,
                        None,
                    )
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/system/upgrades/preflight") => {
            let upg_cfg = storage.get_upgrade_settings().unwrap_or_default();
            let pubkey = cfg
                .update_pubkey_hex
                .as_deref()
                .unwrap_or(crate::updater::DEFAULT_RELEASE_PUBKEY_HEX);
            let Some(ref signed) = upg_cfg.cached_manifest else {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"No verified release manifest cached yet. Click Check for Updates first."}"#, true, None);
            };
            let payload = match crate::updater::verify_manifest_signature(signed, pubkey) {
                Ok(p) => p,
                Err(e) => return write_text(stream, 403, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            };
            let Some(rel) = payload.channels.get(&upg_cfg.channel) else {
                return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Selected channel not present in release manifest"}"#, true, None);
            };
            let mut report = crate::updater::run_preflight_check(&storage, rel, &upg_cfg.channel);
            if let Some(pending_ver) = effective_pending_restart_version(&cfg.data_dir) {
                report.can_apply_automatically = false;
                report.summary = format!(
                    "Upgrade to v{pending_ver} is already installed on disk and waiting for a server restart. Restart ZeeML CMS to activate v{pending_ver} before applying another upgrade."
                );
            }
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "report": report }).to_string(), true, None)
        }
        ("POST", "/api/v1/system/upgrades/apply") => {
            if let Some(pending_ver) = effective_pending_restart_version(&cfg.data_dir) {
                let err = format!(
                    "Upgrade to v{pending_ver} is already installed on disk and waiting for a server restart. Restart ZeeML CMS to activate v{pending_ver} before applying another upgrade."
                );
                return write_text(stream, 409, "application/json; charset=utf-8", &json!({ "status": "error", "error": err }).to_string(), true, None);
            }
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let mut decisions: HashMap<String, String> = HashMap::new();
            if let Some(obj) = v.get("decisions").and_then(|d| d.as_object()) {
                for (k, val) in obj {
                    if let Some(s) = val.as_str() {
                        decisions.insert(k.clone(), s.to_string());
                    }
                }
            }
            let upg_cfg = storage.get_upgrade_settings().unwrap_or_default();
            let pubkey = cfg
                .update_pubkey_hex
                .as_deref()
                .unwrap_or(crate::updater::DEFAULT_RELEASE_PUBKEY_HEX);
            let Some(ref signed) = upg_cfg.cached_manifest else {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"No verified release manifest cached. Click Check for Updates first."}"#, true, None);
            };
            let payload = match crate::updater::verify_manifest_signature(signed, pubkey) {
                Ok(p) => p,
                Err(e) => return write_text(stream, 403, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            };
            let Some(rel) = payload.channels.get(&upg_cfg.channel) else {
                return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Selected channel not present in release manifest"}"#, true, None);
            };
            let actor = match identity {
                AuthIdentity::AdminSession(u) => u.email.clone(),
                AuthIdentity::EnvMasterToken => "env_master_token".to_string(),
                _ => "admin".to_string(),
            };
            match crate::updater::apply_upgrade(&cfg.data_dir, &storage, rel, &upg_cfg.channel, &decisions, &actor, cfg.is_prod, true) {
                Ok(res) => {
                    if res.binary_swapped {
                        set_pending_restart_version(Some(rel.version.clone()));
                    }
                    log_audit(&storage, identity, "upgrades.apply", &rel.version, &res.status);
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "result": res }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/system/restart") => {
            if crate::updater::detect_runtime_mode() == "container" {
                let payload = json!({
                    "status": "ok",
                    "restarting": false,
                    "container_mode": true,
                    "message": "Container mode detected. Run `docker restart zeeml-cms` (or pull the new image and restart) to activate updates."
                })
                .to_string();
                return write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None);
            }
            log_audit(&storage, identity, "system.restart", crate::updater::CURRENT_CMS_VERSION, "scheduled");
            let payload = json!({
                "status": "ok",
                "restarting": true,
                "message": "Restarting ZeeML CMS to activate the updated binary..."
            })
            .to_string();
            let res = write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None);
            RESTART_REQUESTED.store(true, Ordering::SeqCst);
            let wake_host = if cfg.host == "0.0.0.0" {
                "127.0.0.1"
            } else if cfg.host == "::" || cfg.host == "[::]" {
                "::1"
            } else {
                cfg.host.as_str()
            };
            let wake_addr = format!("{wake_host}:{}", cfg.port);
            if let Ok(sock_addr) = wake_addr.parse() {
                let _ = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(200));
            }
            res
        }
        ("POST", "/api/v1/migrate/preview") => {
            match serde_json::from_slice::<crate::migrate::runner::MigrationRequest>(body) {
                Ok(req) => match crate::migrate::runner::run_migration_preview(&req, cfg, &storage) {
                    Ok(resp) => {
                        let payload = json!({
                            "status": "ok",
                            "preview": resp.preview,
                            "skipped_items": resp.skipped_items,
                            "detected_headers": resp.detected_headers,
                            "effective_mapping": resp.effective_mapping
                        })
                        .to_string();
                        write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
                    }
                    Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                },
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid migration request JSON: {e}") }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/migrate/commit") => {
            match serde_json::from_slice::<crate::migrate::runner::MigrationRequest>(body) {
                Ok(req) => {
                    let actor = match identity {
                        AuthIdentity::AdminSession(u) => u.email.clone(),
                        AuthIdentity::ScopedToken(t) => format!("token:{}", t.name),
                        AuthIdentity::EnvMasterToken => "master_token".to_string(),
                        _ => "admin".to_string(),
                    };
                    match crate::migrate::runner::run_migration_commit(&req, cfg, &storage, &actor) {
                        Ok(report) => {
                            log_audit(
                                &storage,
                                identity,
                                "migrate.commit",
                                &report.snapshot_id,
                                &format!(
                                    "source={:?}, created={}, overwritten={}, renamed={}, redirects={}",
                                    report.source, report.created, report.overwritten, report.renamed, report.redirects_created
                                ),
                            );
                            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "report": report }).to_string(), true, None)
                        }
                        Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                    }
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid migration request JSON: {e}") }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/migrate/rollback") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let snap_id = v.get("snapshot_id").and_then(|s| s.as_str()).unwrap_or("").trim();
            match crate::migrate::runner::run_migration_rollback(&cfg.data_dir, &storage, snap_id) {
                Ok(rb) => {
                    log_audit(
                        &storage,
                        identity,
                        "migrate.rollback",
                        &rb.snapshot_id,
                        &format!(
                            "removed_entries={}, removed_redirects={}, restored_entries={}",
                            rb.removed_entries, rb.removed_redirects, rb.restored_entries
                        ),
                    );
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "rollback": rb }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/system/upgrades/rollback") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let snap_id = v.get("snapshot_id").and_then(|s| s.as_str()).unwrap_or("").trim();
            match crate::updater::rollback_to_snapshot(&cfg.data_dir, &storage, snap_id) {
                Ok(meta) => {
                    set_pending_restart_version(None);
                    log_audit(&storage, identity, "upgrades.rollback", &meta.id, &format!("Restored v{}", meta.from_version));
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "restored": meta, "message": "Pre-upgrade database snapshot restored. Restart ZeeML CMS to complete rollback." }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/system/diagnostic") => {
            let smtp = storage.get_smtp_config().unwrap_or_default();
            let payload = json!({
                "status": "ok",
                "format": "zeeml-cms-diagnostic-v1",
                "generated_at": now_iso_utc(),
                "engine": "zeeml-cms-rust",
                "version": env!("CARGO_PKG_VERSION"),
                "env_mode": if cfg.is_prod { "production" } else { "development" },
                "site_url": cfg.site_url,
                "counts": {
                    "entries": storage.list_entries().map(|v| v.len()).unwrap_or(0),
                    "schemas": storage.list_schemas().map(|v| v.len()).unwrap_or(0),
                    "components": storage.list_components().map(|v| v.len()).unwrap_or(0),
                    "media": storage.list_media().map(|v| v.len()).unwrap_or(0),
                    "redirects": storage.list_redirects().map(|v| v.len()).unwrap_or(0),
                    "webhooks": storage.list_webhooks().map(|v| v.len()).unwrap_or(0),
                    "api_tokens": storage.list_api_tokens().map(|v| v.len()).unwrap_or(0),
                    "transfer_tokens": storage.list_transfer_tokens().map(|v| v.len()).unwrap_or(0),
                    "admin_users": storage.list_admin_users().map(|v| v.len()).unwrap_or(0),
                    "audit_logs": storage.count_audit_logs().unwrap_or(0),
                    "crawl_events": storage.count_crawl_events().unwrap_or(0)
                },
                "security": {
                    "has_admin": storage.has_admin_users().unwrap_or(false),
                    "env_token_configured": cfg.api_token.is_some(),
                    "public_api_policy": storage.get_public_api_policy().unwrap_or_default(),
                    "smtp_configured": !smtp.host.trim().is_empty()
                }
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/entries/workflow") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let slug = v.get("slug").and_then(|s| s.as_str()).unwrap_or("").trim();
            let stage = v.get("stage").and_then(|s| s.as_str()).unwrap_or("").trim();
            let note = v.get("note").and_then(|s| s.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if !matches!(stage, "draft" | "in_review" | "approved" | "published") {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Stage must be draft, in_review, approved, or published"}"#, true, None);
            }
            if let AuthIdentity::AdminSession(u) = identity {
                if u.role == "author" && matches!(stage, "approved" | "published") {
                    return write_text(stream, 403, "application/json; charset=utf-8", r#"{"status":"error","error":"Forbidden: Authors can only move entries to Draft or In Review"}"#, true, None);
                }
            }
            let Ok(Some(mut entry)) = storage.get_entry_by_slug(slug) else {
                return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Entry not found"}"#, true, None);
            };
            entry.review_stage = Some(stage.to_string());
            if note.is_some() {
                entry.review_note = note.clone();
            }
            if stage == "published" {
                entry.status = EntryStatus::Published;
            } else if stage == "draft" {
                entry.status = EntryStatus::Draft;
            }
            entry.updated_at = now_iso_utc();
            match storage.put_entry(&entry) {
                Ok(rev_id) => {
                    log_audit(
                        &storage,
                        identity,
                        "workflow.transition",
                        slug,
                        &format!("stage={stage}{}", note.as_deref().map(|n| format!(" ({n})")).unwrap_or_default()),
                    );
                    if stage == "published" {
                        dispatch_webhooks_async(
                            Arc::clone(&storage),
                            "entry.published",
                            json!({ "slug": entry.slug, "workflow": true, "rev_id": rev_id }),
                        );
                    }
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "entry": entry, "rev_id": rev_id }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/health") => {
            let entries_count = storage.list_entries().map(|v| v.len()).unwrap_or(0);
            let redirects_count = storage.list_redirects().map(|v| v.len()).unwrap_or(0);
            let media_count = storage.list_media().map(|v| v.len()).unwrap_or(0);
            let crawl_events = storage.count_crawl_events().unwrap_or(0);
            let has_admin = storage.has_admin_users().unwrap_or(false);
            let payload = json!({
                "status": "ok",
                "engine": "zeeml-cms-rust",
                "version": crate::updater::CURRENT_CMS_VERSION,
                "mode": "dual_ssr_headless",
                "env_mode": if cfg.is_prod { "production" } else { "development" },
                "entries": entries_count,
                "redirects": redirects_count,
                "media": media_count,
                "crawl_events": crawl_events,
                "has_admin": has_admin,
                "auth_protected": has_admin || cfg.api_token.is_some(),
                "ai_sidecar": cfg.ai_sidecar_url.is_some(),
                "tts_sidecar": cfg.tts_sidecar_url.is_some()
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("GET", "/api/v1/entries") => {
            let auth_enforced =
                cfg.is_prod || cfg.api_token.is_some() || storage.has_admin_users().unwrap_or(false);
            let hide_unpublished = matches!(identity, AuthIdentity::Anonymous) && auth_enforced;
            let strip_private = matches!(identity, AuthIdentity::Anonymous)
                || matches!(identity, AuthIdentity::ScopedToken(t) if t.scope != "full_access");
            let schemas = if strip_private {
                storage.list_schemas().unwrap_or_default()
            } else {
                vec![]
            };
            if let Some(slug) = query.get("slug") {
                match storage.get_entry_by_slug(slug) {
                    Ok(Some(mut entry)) => {
                        if hide_unpublished && entry.status != EntryStatus::Published {
                            return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Entry not found"}"#, true, None);
                        }
                        if hide_unpublished {
                            entry.review_stage = None;
                            entry.review_note = None;
                        }
                        if strip_private {
                            if let Some(sc) = schemas.iter().find(|s| s.id == entry.collection) {
                                strip_private_fields(&mut entry, sc);
                            }
                        }
                        let theme = storage.get_theme().unwrap_or_default();
                        let layout = storage.get_site_layout().unwrap_or_default();
                        let all_entries = storage.list_entries().unwrap_or_default();
                        let all_schemas = storage.list_schemas().unwrap_or_default();
                        let custom_page_tpls = storage.list_page_templates().unwrap_or_default();
                        let eff_tpl = resolve_effective_template(&entry, &all_schemas, &custom_page_tpls);
                        let html = render_document_html_with_template(
                            &cfg.site_url,
                            &cfg.site_name,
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
                        let populate = query
                            .get("populate")
                            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                            .unwrap_or(false);
                        let mut populated_relations = serde_json::Map::new();
                        if populate {
                            if let Ok(Some(sc)) = storage.get_schema(&entry.collection) {
                                let all_schemas = storage.list_schemas().unwrap_or_default();
                                for f in &sc.fields {
                                    if f.field_type == zeeml_cms_core::FieldType::Relation {
                                        if let Some(val) = entry.custom_fields.get(&f.name) {
                                            let slugs: Vec<String> = if f.relation_many {
                                                val.as_array()
                                                    .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                                                    .unwrap_or_default()
                                            } else {
                                                val.as_str().map(|s| vec![s.to_string()]).unwrap_or_default()
                                            };
                                            let mut resolved: Vec<ContentEntry> = slugs
                                                .iter()
                                                .filter_map(|sl| all_entries.iter().find(|e| &e.slug == sl).cloned())
                                                .filter(|e| !hide_unpublished || e.status == EntryStatus::Published)
                                                .collect();
                                            if strip_private {
                                                for r in &mut resolved {
                                                    if let Some(rsc) = all_schemas.iter().find(|s| s.id == r.collection) {
                                                        strip_private_fields(r, rsc);
                                                    }
                                                }
                                            }
                                            let v = if f.relation_many {
                                                serde_json::to_value(resolved).unwrap_or(Value::Null)
                                            } else {
                                                resolved.into_iter().next().and_then(|x| serde_json::to_value(x).ok()).unwrap_or(Value::Null)
                                            };
                                            populated_relations.insert(f.name.clone(), v);
                                        }
                                    }
                                }
                            }
                        }
                        let payload = json!({
                            "status": "ok",
                            "entry": entry,
                            "populated_relations": populated_relations,
                            "html": html,
                            "markdown": markdown,
                            "audit": audit
                        })
                        .to_string();
                        write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
                    }
                    _ => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Entry not found"}"#, true, None),
                }
            } else {
                let mut entries = storage.list_entries().unwrap_or_default();
                if hide_unpublished {
                    entries.retain(|e| e.status == EntryStatus::Published);
                    for entry in &mut entries {
                        entry.review_stage = None;
                        entry.review_note = None;
                    }
                }
                if strip_private && !schemas.is_empty() {
                    for entry in &mut entries {
                        if let Some(sc) = schemas.iter().find(|s| s.id == entry.collection) {
                            strip_private_fields(entry, sc);
                        }
                    }
                }
                let payload = json!({ "status": "ok", "entries": entries }).to_string();
                write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
            }
        }
        ("POST", "/api/v1/entries") => match serde_json::from_slice::<ContentEntry>(body) {
            Ok(mut entry) => {
                let existing = storage.get_entry_by_slug(&entry.slug).ok().flatten();
                let now = now_iso_utc();
                if entry.id.trim().is_empty() {
                    entry.id = existing
                        .as_ref()
                        .map(|e| e.id.clone())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| {
                            let sanitized: String = entry
                                .slug
                                .trim_matches('/')
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                                .collect();
                            let slug_token = sanitized.trim_matches('-');
                            let base = if slug_token.is_empty() { "home" } else { slug_token };
                            let millis = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis();
                            format!("entry-{base}-{millis}")
                        });
                }
                if entry.collection.trim().is_empty() {
                    entry.collection = existing
                        .as_ref()
                        .map(|e| e.collection.clone())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "pages".to_string());
                }
                if entry.seo.canonical_path.trim().is_empty() {
                    entry.seo.canonical_path = entry.slug.clone();
                }
                if entry.published_at.trim().is_empty() {
                    entry.published_at = existing
                        .as_ref()
                        .map(|e| e.published_at.clone())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| now.clone());
                }
                if entry.updated_at.trim().is_empty() {
                    entry.updated_at = now.clone();
                }
                if let AuthIdentity::AdminSession(u) = identity {
                    if u.role == "author" {
                        if entry.status == EntryStatus::Published {
                            return write_text(
                                stream,
                                403,
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"Forbidden: Authors can only save Draft entries. An Editor or Super Admin must publish."}"#,
                                true,
                                None,
                            );
                        }
                        if existing.as_ref().map(|e| e.status == EntryStatus::Published).unwrap_or(false) {
                            return write_text(
                                stream,
                                403,
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"Forbidden: Authors cannot overwrite or unpublish an already-published page."}"#,
                                true,
                                None,
                            );
                        }
                        let pub_changed = entry.publish_at != existing.as_ref().and_then(|e| e.publish_at.clone());
                        let unpub_changed = entry.unpublish_at != existing.as_ref().and_then(|e| e.unpublish_at.clone());
                        if (entry.publish_at.is_some() && pub_changed)
                            || (entry.unpublish_at.is_some() && unpub_changed)
                        {
                            return write_text(
                                stream,
                                403,
                                "application/json; charset=utf-8",
                                r#"{"status":"error","error":"Forbidden: Authors cannot schedule publish_at/unpublish_at."}"#,
                                true,
                                None,
                            );
                        }
                    }
                }
                if let Err(errs) = validate_entry(&entry) {
                    let payload = json!({ "status": "error", "validation_errors": errs }).to_string();
                    return write_text(stream, 400, "application/json; charset=utf-8", &payload, true, None);
                }
                if let Ok(Some(schema)) = storage.get_schema(&entry.collection) {
                    let all_existing = storage.list_entries().unwrap_or_default();
                    let components = storage.list_components().unwrap_or_default();
                    if let Err(errs) = validate_entry_against_schema_with_components(
                        &entry,
                        &schema,
                        &all_existing,
                        &components,
                    ) {
                        let payload = json!({ "status": "error", "validation_errors": errs }).to_string();
                        return write_text(stream, 400, "application/json; charset=utf-8", &payload, true, None);
                    }
                }
                match storage.put_entry(&entry) {
                    Ok(rev_id) => {
                        log_audit(&storage, identity, "entry.save", &entry.slug, &format!("status={:?}, rev={rev_id}", entry.status));
                        let theme = storage.get_theme().unwrap_or_default();
                        let layout = storage.get_site_layout().unwrap_or_default();
                        let all_entries = storage.list_entries().unwrap_or_default();
                        let all_schemas = storage.list_schemas().unwrap_or_default();
                        let custom_page_tpls = storage.list_page_templates().unwrap_or_default();
                        let eff_tpl = resolve_effective_template(&entry, &all_schemas, &custom_page_tpls);
                        let html = render_document_html_with_template(
                            &cfg.site_url,
                            &cfg.site_name,
                            &entry,
                            &theme,
                            &layout,
                            &SiteIntegrations::default(),
                            &all_entries,
                            &CustomThemeShell::default(),
                            &eff_tpl,
                        );
                        let audit = audit_entry(&entry, &html);
                        let ev_name = if entry.status == EntryStatus::Published {
                            "entry.published"
                        } else {
                            "entry.updated"
                        };
                        dispatch_webhooks_async(
                            Arc::clone(&storage),
                            ev_name,
                            json!({
                                "slug": entry.slug,
                                "collection": entry.collection,
                                "title": entry.seo.title,
                                "rev_id": rev_id
                            }),
                        );
                        let payload = json!({ "status": "ok", "id": entry.id, "slug": entry.slug, "rev_id": rev_id, "audit": audit, "entry": entry }).to_string();
                        write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
                    }
                    Err(err) => {
                        let payload = json!({ "status": "error", "error": err }).to_string();
                        write_text(stream, 500, "application/json; charset=utf-8", &payload, true, None)
                    }
                }
            }
            Err(err) => {
                let payload = json!({ "status": "error", "error": format!("Invalid JSON: {err}") }).to_string();
                write_text(stream, 400, "application/json; charset=utf-8", &payload, true, None)
            }
        },
        ("DELETE", "/api/v1/entries") => {
            let slug = query.get("slug").map(|s| s.as_str()).unwrap_or("");
            if slug.is_empty() || slug == "/" {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Cannot delete root '/' or empty slug"}"#, true, None);
            }
            let deleted = storage.delete_entry(slug).unwrap_or(false);
            if deleted {
                log_audit(&storage, identity, "entry.delete", slug, "Deleted entry");
                dispatch_webhooks_async(
                    Arc::clone(&storage),
                    "entry.deleted",
                    json!({ "slug": slug }),
                );
            }
            let payload = json!({ "status": "ok", "deleted": deleted, "slug": slug }).to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/entries/bulk") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let action = v.get("action").and_then(|s| s.as_str()).unwrap_or("").trim();
            let slugs: Vec<String> = v
                .get("slugs")
                .and_then(|a| a.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if !matches!(action, "publish" | "draft" | "archive" | "delete") || slugs.is_empty() {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Invalid bulk action or empty slugs"}"#, true, None);
            }
            if let AuthIdentity::AdminSession(u) = identity {
                if u.role == "author" && matches!(action, "publish" | "delete") {
                    return write_text(stream, 403, "application/json; charset=utf-8", r#"{"status":"error","error":"Forbidden: Authors cannot bulk publish or delete entries"}"#, true, None);
                }
            }
            let now = now_iso_utc();
            let mut affected = 0usize;
            let mut skipped = 0usize;
            for sl in slugs {
                if action == "delete" {
                    if sl == "/" {
                        skipped += 1;
                        continue;
                    }
                    if storage.delete_entry(&sl).unwrap_or(false) {
                        affected += 1;
                    } else {
                        skipped += 1;
                    }
                } else if let Ok(Some(mut entry)) = storage.get_entry_by_slug(&sl) {
                    entry.status = match action {
                        "publish" => EntryStatus::Published,
                        "draft" => EntryStatus::Draft,
                        _ => EntryStatus::Archived,
                    };
                    entry.updated_at = now.clone();
                    if storage.put_entry(&entry).is_ok() {
                        affected += 1;
                    } else {
                        skipped += 1;
                    }
                } else {
                    skipped += 1;
                }
            }
            log_audit(
                &storage,
                identity,
                "entry.bulk",
                action,
                &format!("affected={affected} skipped={skipped}"),
            );
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "action": action, "affected": affected, "skipped": skipped }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/scheduler/run") => {
            let (published, unpublished) = run_scheduled_transitions(Arc::clone(&storage));
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "published": published, "unpublished": unpublished, "checked_at": now_iso_utc() }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/entries/rename") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let old_slug = v.get("old_slug").and_then(|s| s.as_str()).unwrap_or("").trim();
            let new_slug = v.get("new_slug").and_then(|s| s.as_str()).unwrap_or("").trim();
            let create_redirect = v.get("create_redirect").and_then(|b| b.as_bool()).unwrap_or(true);
            let overwrite = v.get("overwrite").and_then(|b| b.as_bool()).unwrap_or(false);
            if old_slug.is_empty() || old_slug == "/" || new_slug == "/" || !new_slug.starts_with('/') || new_slug.starts_with("//") || old_slug == new_slug {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Invalid old_slug or new_slug for rename"}"#, true, None);
            }
            if !overwrite && storage.get_entry_by_slug(new_slug).ok().flatten().is_some() {
                return write_text(stream, 409, "application/json; charset=utf-8", r#"{"status":"error","error":"Destination slug already exists. Choose a different slug or pass overwrite=true."}"#, true, None);
            }
            let Ok(Some(mut entry)) = storage.get_entry_by_slug(old_slug) else {
                return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Source entry not found"}"#, true, None);
            };
            entry.slug = new_slug.to_string();
            entry.seo.canonical_path = new_slug.to_string();
            if let Err(errs) = validate_entry(&entry) {
                return write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "validation_errors": errs }).to_string(), true, None);
            }
            if let Err(e) = storage.put_entry(&entry) {
                return write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None);
            }
            let _ = storage.delete_entry(old_slug);
            let mut redirect_created = false;
            if create_redirect {
                let rule = RedirectRule {
                    from_path: old_slug.to_string(),
                    to_path: new_slug.to_string(),
                    status_code: 301,
                };
                if storage.put_redirect(&rule).is_ok() {
                    redirect_created = true;
                }
            }
            log_audit(
                &storage,
                identity,
                "entry.rename",
                new_slug,
                &format!("from={old_slug} redirect={redirect_created}"),
            );
            let payload = json!({
                "status": "ok",
                "old_slug": old_slug,
                "new_slug": new_slug,
                "redirect_created": redirect_created
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("GET", "/api/v1/system/backup") => {
            let exported_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let payload = json!({
                "status": "ok",
                "format": "zeeml-cms-backup-v1",
                "exported_at_epoch_sec": exported_at,
                "site_name": cfg.site_name,
                "entries": storage.list_entries().unwrap_or_default(),
                "theme": storage.get_theme().unwrap_or_default(),
                "layout": storage.get_site_layout().unwrap_or_default(),
                "redirects": storage.list_redirects().unwrap_or_default(),
                "integrations": storage.get_integrations().unwrap_or_default(),
                "webhooks": storage.list_webhooks().unwrap_or_default(),
                "schemas": storage.list_schemas().unwrap_or_default(),
                "custom_templates": storage.list_custom_templates().unwrap_or_default(),
                "page_templates": storage.list_page_templates().unwrap_or_default()
            })
            .to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("GET", "/api/v1/revisions") => {
            let slug = query.get("slug").map(|s| s.as_str());
            let revisions = storage.list_revisions(slug).unwrap_or_default();
            let payload = json!({ "status": "ok", "revisions": revisions }).to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/revisions/restore") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let rev_id = v.get("rev_id").and_then(|n| n.as_u64()).unwrap_or(0);
            match storage.restore_revision(rev_id) {
                Ok(Some(entry)) => {
                    let payload = json!({ "status": "ok", "restored_slug": entry.slug, "entry": entry }).to_string();
                    write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
                }
                Ok(None) => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Revision not found"}"#, true, None),
                Err(e) => {
                    let payload = json!({ "status": "error", "error": e }).to_string();
                    write_text(stream, 500, "application/json; charset=utf-8", &payload, true, None)
                }
            }
        }
        ("GET", "/api/v1/redirects") => {
            let redirects = storage.list_redirects().unwrap_or_default();
            let payload = json!({ "status": "ok", "redirects": redirects }).to_string();
            write_text(stream, 200, "application/json; charset=utf-8", &payload, true, None)
        }
        ("POST", "/api/v1/redirects") => match serde_json::from_slice::<RedirectRule>(body) {
            Ok(rule) => match storage.put_redirect(&rule) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "redirect": rule }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid redirect JSON: {e}") }).to_string(), true, None),
        },
        ("DELETE", "/api/v1/redirects") => {
            let from = query
                .get("from")
                .or_else(|| query.get("from_path"))
                .map(|s| s.as_str())
                .unwrap_or("");
            let deleted = storage.delete_redirect(from).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/theme") => {
            let theme = storage.get_theme().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "theme": theme }).to_string(), true, None)
        }
        ("POST", "/api/v1/theme") => match serde_json::from_slice::<ThemeTokens>(body) {
            Ok(theme) => match storage.set_theme(&theme) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "theme": theme }).to_string(), true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid theme JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/theme/shell") => {
            let shell = storage.get_custom_theme_shell().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "shell": shell }).to_string(), true, None)
        }
        ("POST", "/api/v1/theme/shell") => match serde_json::from_slice::<CustomThemeShell>(body) {
            Ok(shell) => match storage.set_custom_theme_shell(&shell) {
                Ok(_) => {
                    log_audit(&storage, identity, "theme_shell.update", "custom_theme_shell", &format!("enabled={}", shell.enabled));
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "shell": shell }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid theme shell JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/layout") => {
            let layout = storage.get_site_layout().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "layout": layout }).to_string(), true, None)
        }
        ("POST", "/api/v1/layout") => match serde_json::from_slice::<SiteLayout>(body) {
            Ok(layout) => {
                if let Err(errs) = validate_site_layout(&layout) {
                    return write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "validation_errors": errs }).to_string(), true, None);
                }
                match storage.set_site_layout(&layout) {
                    Ok(_) => {
                        dispatch_webhooks_async(
                            Arc::clone(&storage),
                            "layout.updated",
                            json!({ "brand_name": layout.brand_name }),
                        );
                        write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "layout": layout }).to_string(), true, None)
                    }
                    Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                }
            }
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid layout JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/templates") => {
            let builtins: Vec<Value> = list_starter_templates()
                .into_iter()
                .map(|t| {
                    let mut v = serde_json::to_value(t).unwrap_or(Value::Null);
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("is_custom".to_string(), Value::Bool(false));
                    }
                    v
                })
                .collect();
            let customs: Vec<Value> = storage
                .list_custom_templates()
                .unwrap_or_default()
                .into_iter()
                .map(|t| {
                    let mut v = serde_json::to_value(t).unwrap_or(Value::Null);
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("is_custom".to_string(), Value::Bool(true));
                    }
                    v
                })
                .collect();
            let mut all = builtins;
            all.extend(customs);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "templates": all }).to_string(), true, None)
        }
        ("POST", "/api/v1/templates/custom") => match serde_json::from_slice::<StarterTemplate>(body) {
            Ok(tpl) => match storage.put_custom_template(&tpl) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "template": tpl }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid template JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/page-templates") => {
            let built_in = list_builtin_page_templates();
            let custom = storage.list_page_templates().unwrap_or_default();
            let mut all = built_in.clone();
            all.extend(custom.clone());
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "built_in": built_in, "custom": custom, "all": all }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/page-templates") => match serde_json::from_slice::<PageTemplate>(body) {
            Ok(tpl) => match storage.put_page_template(&tpl) {
                Ok(_) => {
                    log_audit(&storage, identity, "page_template.saved", &tpl.id, &tpl.name);
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "template": tpl }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid page template JSON: {e}") }).to_string(), true, None),
        },
        ("DELETE", "/api/v1/page-templates") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            match storage.delete_page_template(id) {
                Ok(deleted) => {
                    if deleted {
                        log_audit(&storage, identity, "page_template.deleted", id, "deleted");
                    }
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("DELETE", "/api/v1/templates/custom") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_custom_template(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("POST", "/api/v1/templates/apply") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let tid = v.get("template_id").and_then(|s| s.as_str()).unwrap_or("");
            let replace_home = v.get("replace_home").and_then(|b| b.as_bool()).unwrap_or(true);
            let target_slug = v.get("target_slug").and_then(|s| s.as_str()).map(|s| s.trim()).filter(|s| s.starts_with('/'));
            let tpl = find_starter_template(tid)
                .or_else(|| storage.get_custom_template(tid).ok().flatten());
            let Some(mut tpl) = tpl else {
                return write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Template not found"}"#, true, None);
            };
            let _ = storage.set_theme(&tpl.theme);
            let applied_slug = if let Some(slug) = target_slug {
                tpl.sample_entry.slug = slug.to_string();
                tpl.sample_entry.seo.canonical_path = slug.to_string();
                let _ = storage.put_entry(&tpl.sample_entry);
                slug.to_string()
            } else if replace_home {
                let _ = storage.put_entry(&tpl.sample_entry);
                tpl.sample_entry.slug.clone()
            } else {
                "/".to_string()
            };
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "applied": tpl.id, "slug": applied_slug, "theme": tpl.theme }).to_string(), true, None)
        }
        ("GET", "/api/v1/media") => {
            let media = storage.list_media().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "media": media }).to_string(), true, None)
        }
        ("POST", "/api/v1/media") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let filename = v.get("filename").and_then(|s| s.as_str()).unwrap_or("upload.png");
            let mime = v.get("mime").and_then(|s| s.as_str()).unwrap_or("image/png");
            let alt = v.get("alt").and_then(|s| s.as_str()).unwrap_or("Uploaded image");
            let caption = v.get("caption").and_then(|s| s.as_str()).unwrap_or("");
            let folder = v.get("folder").and_then(|s| s.as_str()).unwrap_or("/");
            let b64 = v.get("data_base64").and_then(|s| s.as_str()).unwrap_or("");
            let raw_b64 = b64.split_once(',').map(|(_, rest)| rest).unwrap_or(b64);
            match decode_base64(raw_b64).and_then(|bytes| storage.save_media_in_folder(filename, mime, alt, caption, folder, &bytes)) {
                Ok(asset) => {
                    dispatch_webhooks_async(
                        Arc::clone(&storage),
                        "media.created",
                        json!({ "id": asset.id, "url": asset.url, "filename": asset.filename, "folder": asset.folder }),
                    );
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "asset": asset }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/media/update") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("");
            let filename = v.get("filename").and_then(|s| s.as_str());
            let alt = v.get("alt").and_then(|s| s.as_str());
            let caption = v.get("caption").and_then(|s| s.as_str());
            let folder = v.get("folder").and_then(|s| s.as_str());
            match storage.update_media_meta(id, filename, alt, caption, folder) {
                Ok(Some(asset)) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "asset": asset }).to_string(), true, None),
                Ok(None) => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Media asset not found"}"#, true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/media/replace") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("");
            let mime = v.get("mime").and_then(|s| s.as_str()).unwrap_or("image/png");
            let b64 = v.get("data_base64").and_then(|s| s.as_str()).unwrap_or("");
            let raw_b64 = b64.split_once(',').map(|(_, rest)| rest).unwrap_or(b64);
            match decode_base64(raw_b64).and_then(|bytes| storage.replace_media_file(id, mime, &bytes)) {
                Ok(Some(asset)) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "asset": asset }).to_string(), true, None),
                Ok(None) => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Media asset not found"}"#, true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/media/import-url") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let url = v.get("url").and_then(|s| s.as_str()).unwrap_or("").trim();
            let alt = v.get("alt").and_then(|s| s.as_str()).unwrap_or("Imported image");
            let caption = v.get("caption").and_then(|s| s.as_str()).unwrap_or("");
            let folder = v.get("folder").and_then(|s| s.as_str()).unwrap_or("/");
            match download_remote_image(url)
                .and_then(|(fname, mime, bytes)| storage.save_media_in_folder(&fname, &mime, alt, caption, folder, &bytes))
            {
                Ok(asset) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "asset": asset }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("DELETE", "/api/v1/media") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_media(id).unwrap_or(false);
            if deleted {
                log_audit(&storage, identity, "media.delete", id, "Deleted media asset");
                dispatch_webhooks_async(
                    Arc::clone(&storage),
                    "media.deleted",
                    json!({ "id": id }),
                );
            }
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("POST", "/api/v1/preview") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let entry_val = v.get("entry").cloned().unwrap_or(Value::Null);
            let theme: ThemeTokens = v
                .get("theme")
                .and_then(|t| serde_json::from_value(t.clone()).ok())
                .unwrap_or_else(|| storage.get_theme().unwrap_or_default());
            let layout: SiteLayout = v
                .get("layout")
                .and_then(|l| serde_json::from_value(l.clone()).ok())
                .unwrap_or_else(|| storage.get_site_layout().unwrap_or_default());
            let all_entries = storage.list_entries().unwrap_or_default();
            let schemas: Vec<ContentTypeSchema> = v
                .get("schemas")
                .and_then(|s| serde_json::from_value(s.clone()).ok())
                .unwrap_or_else(|| storage.list_schemas().unwrap_or_default());
            let custom_page_tpls: Vec<PageTemplate> = v
                .get("page_templates")
                .and_then(|p| serde_json::from_value(p.clone()).ok())
                .unwrap_or_else(|| storage.list_page_templates().unwrap_or_default());
            match serde_json::from_value::<ContentEntry>(entry_val) {
                Ok(entry) => {
                    if let Err(errs) = validate_entry(&entry) {
                        return write_text(stream, 400, "application/json; charset=utf-8", &json!({ "ok": false, "validation_errors": errs }).to_string(), true, None);
                    }
                    let eff_tpl = resolve_effective_template(&entry, &schemas, &custom_page_tpls);
                    let html = render_document_html_with_template(
                        &cfg.site_url,
                        &cfg.site_name,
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
                    write_text(stream, 200, "application/json; charset=utf-8", &json!({ "ok": true, "html": html, "markdown": markdown, "audit": audit, "effective_template_id": eff_tpl.id, "effective_archetype": eff_tpl.archetype.as_str() }).to_string(), true, None)
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "ok": false, "validation_errors": [e.to_string()] }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/seo/site-health") => {
            let entries = storage.list_entries().unwrap_or_default();
            let theme = storage.get_theme().unwrap_or_default();
            let layout = storage.get_site_layout().unwrap_or_default();
            let schemas = storage.list_schemas().unwrap_or_default();
            let custom_page_tpls = storage.list_page_templates().unwrap_or_default();
            let redirects: Vec<RedirectInfo> = storage
                .list_redirects()
                .unwrap_or_default()
                .into_iter()
                .map(|r| RedirectInfo {
                    from_path: r.from_path,
                    to_path: r.to_path,
                    status_code: r.status_code,
                })
                .collect();
            let report = analyze_site_health_with_templates(&cfg.site_url, &cfg.site_name, &entries, &redirects, &theme, &layout, &schemas, &custom_page_tpls);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "site_health": report }).to_string(), true, None)
        }
        ("GET", "/api/v1/seo/crawler-pulse") => {
            let events = storage.list_crawl_events(25_000).unwrap_or_default();
            let published_slugs: Vec<String> = storage
                .list_entries()
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.status == EntryStatus::Published)
                .map(|e| e.slug)
                .collect();
            let pulse = build_crawler_pulse_with_diagnostics(
                &events,
                &published_slugs,
                current_crawler_diagnostics(cfg),
            );
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "crawler_pulse": pulse }).to_string(), true, None)
        }
        ("POST", "/api/v1/seo/bot-ranges/refresh") => {
            let result = sync_official_bot_ranges(&storage);
            log_audit(
                &storage,
                identity,
                "seo.bot_ranges_refresh",
                "system",
                &format!("ok={}, failed={}, cidrs={}", result.feeds_ok, result.feeds_failed, result.total_cidrs),
            );
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "sync": result }).to_string(), true, None)
        }
        ("GET", "/api/v1/seo/setup-snippets") => {
            let base = cfg.site_url.trim_end_matches('/');
            let vps_snippet = format!(
                "# Set on your VPS or Docker container to stream Nginx/Caddy/Apache logs automatically\nZEEML_CMS_ACCESS_LOG=/var/log/nginx/access.log\nZEEML_CMS_ACCESS_LOG_POLL_SECS=15\nZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1\nZEEML_CMS_BOT_IP_SYNC=1\n\n# Docker read-only log mount example:\ndocker run -d --name zeeml-cms \\\n  -p 127.0.0.1:5090:5090 \\\n  -v zeeml_cms_data:/data \\\n  -v /var/log/nginx/access.log:/logs/access.log:ro \\\n  -e ZEEML_CMS_ACCESS_LOG=/logs/access.log \\\n  -e ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1 \\\n  -e ZEEML_CMS_SITE_URL={base} \\\n  ghcr.io/zee-ml/zeeml-cms:v{}",
                env!("CARGO_PKG_VERSION")
            );
            let cf_worker = format!(
                "// Cloudflare Worker (Free Plan) — forwards bot-only edge HIT & MISS logs\n// Set secrets: CMS_URL={base}  CMS_SEO_TOKEN=<seo:ingest token>\nconst BOT_RE = /(googlebot|google-inspectiontool|googleother|adsbot-google|bingbot|adidxbot|applebot|duckduckbot|yandexbot|gptbot|oai-searchbot|chatgpt-user|claudebot|claude-web|anthropic-ai|perplexitybot|perplexity-user|meta-externalagent|meta-externalfetcher)/i;\n\nexport default {{\n  async fetch(request, env, ctx) {{\n    const start = Date.now();\n    const res = await fetch(request);\n    const ua = request.headers.get('user-agent') || '';\n    if (BOT_RE.test(ua)) {{\n      const url = new URL(request.url);\n      const event = {{\n        ip: request.headers.get('cf-connecting-ip') || '',\n        user_agent: ua,\n        path: url.pathname,\n        method: request.method,\n        status: res.status,\n        bytes_sent: Number(res.headers.get('content-length') || 0),\n        ttfb_ms: Date.now() - start,\n        cache_status: res.headers.get('cf-cache-status') || 'DYNAMIC',\n        source: 'cloudflare_worker',\n        ts_epoch_sec: Math.floor(Date.now() / 1000)\n      }};\n      ctx.waitUntil(fetch(`${{env.CMS_URL}}/api/v1/seo/logs/ingest`, {{\n        method: 'POST',\n        headers: {{ 'Content-Type': 'application/json', 'Authorization': `Bearer ${{env.CMS_SEO_TOKEN}}` }},\n        body: JSON.stringify({{ events: [event] }})\n      }}).catch(() => {{}}));\n    }}\n    return res;\n  }}\n}};"
            );
            let nextjs_snippet = format!(
                "// Next.js middleware.ts — async non-blocking bot hit reporting\nconst CMS_URL = '{base}';\nconst BOT_RE = /(googlebot|bingbot|applebot|gptbot|oai-searchbot|claudebot|perplexitybot)/i;\n\nexport function reportBotHit(req: Request, status: number, ttfbMs: number) {{\n  const ua = req.headers.get('user-agent') || '';\n  if (!BOT_RE.test(ua)) return;\n  const ip = (req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for') || '').split(',')[0].trim();\n  fetch(`${{CMS_URL}}/api/v1/seo/logs/ingest`, {{\n    method: 'POST',\n    headers: {{ 'Content-Type': 'application/json', Authorization: `Bearer ${{process.env.ZEEML_SEO_TOKEN}}` }},\n    body: JSON.stringify({{ events: [{{ ip, user_agent: ua, path: new URL(req.url).pathname, method: req.method, status, ttfb_ms: ttfbMs, source: 'sdk_middleware' }}] }})\n  }}).catch(() => {{}});\n}}"
            );
            let express_snippet = format!(
                "// Express / Node middleware — reports verified crawler traffic to ZeeML CMS\nconst BOT_RE = /(googlebot|bingbot|applebot|gptbot|oai-searchbot|claudebot|perplexitybot)/i;\napp.use((req, res, next) => {{\n  const start = Date.now();\n  res.on('finish', () => {{\n    const ua = req.headers['user-agent'] || '';\n    if (!BOT_RE.test(ua)) return;\n    const ip = String(req.headers['cf-connecting-ip'] || req.headers['x-real-ip'] || req.socket.remoteAddress || '');\n    fetch('{base}/api/v1/seo/logs/ingest', {{\n      method: 'POST',\n      headers: {{ 'Content-Type': 'application/json', Authorization: `Bearer ${{process.env.ZEEML_SEO_TOKEN}}` }},\n      body: JSON.stringify({{ events: [{{ ip, user_agent: ua, path: req.path, method: req.method, status: res.statusCode, ttfb_ms: Date.now() - start, source: 'sdk_middleware' }}] }})\n    }}).catch(() => {{}});\n  }});\n  next();\n}});"
            );
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({
                    "status": "ok",
                    "ingest_endpoint": format!("{base}/api/v1/seo/logs/ingest"),
                    "snippets": {
                        "vps_log_tailer": vps_snippet,
                        "cloudflare_worker": cf_worker,
                        "nextjs_middleware": nextjs_snippet,
                        "express_middleware": express_snippet
                    }
                })
                .to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/seo/logs/ingest") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let mut parsed = Vec::new();
            if let Some(raw_logs) = v.get("raw_logs").and_then(|s| s.as_str()) {
                parsed.extend(parse_access_logs(raw_logs));
            }
            if let Some(arr) = v.get("events").and_then(|a| a.as_array()) {
                for item in arr.iter().take(5_000) {
                    let ip = item.get("ip").and_then(|s| s.as_str()).unwrap_or("");
                    let ua = item.get("user_agent").and_then(|s| s.as_str()).unwrap_or("");
                    let p = item.get("path").and_then(|s| s.as_str()).unwrap_or("/");
                    let st = item.get("status").and_then(|n| n.as_u64()).unwrap_or(200) as u16;
                    let method = item.get("method").and_then(|s| s.as_str()).unwrap_or("GET");
                    let bytes_sent = item.get("bytes_sent").and_then(|n| n.as_u64()).unwrap_or(0);
                    let ttfb_ms = item.get("ttfb_ms").and_then(|n| n.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32;
                    let cache_status = item.get("cache_status").and_then(|s| s.as_str()).unwrap_or("");
                    let ts_override = item.get("ts_epoch_sec").and_then(|n| n.as_u64());
                    let raw_src = item.get("source").and_then(|s| s.as_str()).unwrap_or("sdk_middleware");
                    let src = match raw_src {
                        "cloudflare_worker" | "sdk_middleware" | "log_import" => raw_src,
                        _ => "sdk_middleware",
                    };
                    if let Some(ev) = build_crawl_event_rich(ip, ua, p, st, src, method, bytes_sent, ttfb_ms, cache_status, ts_override) {
                        parsed.push(ev);
                    }
                }
            }
            match storage.record_crawl_events_batch(&parsed) {
                Ok(ingested) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "ingested_crawler_events": ingested }).to_string(), true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/seo/logs/prune") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let days = v.get("retention_days").and_then(|n| n.as_u64()).unwrap_or(90);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let cutoff = now.saturating_sub(days.saturating_mul(86_400));
            match storage.prune_crawl_events_older_than(cutoff) {
                Ok(pruned) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "pruned": pruned, "retention_days": days }).to_string(), true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/integrations") => {
            let integrations = storage.get_integrations().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "integrations": integrations }).to_string(), true, None)
        }
        ("POST", "/api/v1/integrations") => match serde_json::from_slice::<SiteIntegrations>(body) {
            Ok(cfg_int) => {
                if let Err(errs) = validate_integrations(&cfg_int) {
                    return write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "validation_errors": errs }).to_string(), true, None);
                }
                match storage.set_integrations(&cfg_int) {
                    Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "integrations": cfg_int }).to_string(), true, None),
                    Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
                }
            }
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid integrations JSON: {e}") }).to_string(), true, None),
        },
        ("GET", "/api/v1/webhooks") => {
            let webhooks = storage.list_webhooks().unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "webhooks": webhooks }).to_string(), true, None)
        }
        ("POST", "/api/v1/webhooks") => match serde_json::from_slice::<WebhookSubscription>(body) {
            Ok(hook) => match storage.put_webhook(&hook) {
                Ok(_) => write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "webhook": hook }).to_string(), true, None),
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            },
            Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": format!("Invalid webhook JSON: {e}") }).to_string(), true, None),
        },
        ("DELETE", "/api/v1/webhooks") => {
            let id = query.get("id").map(|s| s.as_str()).unwrap_or("");
            let deleted = storage.delete_webhook(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("POST", "/api/v1/webhooks/trigger") => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let id = v.get("id").and_then(|s| s.as_str()).unwrap_or("").trim();
            match storage.get_webhook(id) {
                Ok(Some(hook)) => {
                    let test_payload = json!({
                        "test": true,
                        "site_name": cfg.site_name,
                        "site_url": cfg.site_url,
                        "webhook_id": hook.id,
                        "webhook_name": hook.name
                    });
                    let delivery = deliver_webhook_now(&hook, "webhook.test", &test_payload, false);
                    let saved = storage.record_webhook_delivery(&delivery).unwrap_or(delivery);
                    write_text(
                        stream,
                        200,
                        "application/json; charset=utf-8",
                        &json!({ "status": "ok", "delivery": saved }).to_string(),
                        true,
                        None,
                    )
                }
                Ok(None) => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"Webhook not found"}"#, true, None),
                Err(e) => write_text(stream, 500, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/webhooks/deliveries") => {
            let deliveries = storage.list_webhook_deliveries(50).unwrap_or_default();
            write_text(
                stream,
                200,
                "application/json; charset=utf-8",
                &json!({ "status": "ok", "deliveries": deliveries }).to_string(),
                true,
                None,
            )
        }
        ("POST", "/api/v1/forms/submit") => {
            if let Some(retry_after) = form_limiter().check_and_record(peer_ip) {
                let body_429 = json!({
                    "status": "error",
                    "error": format!("Too many form submissions. Please retry in {retry_after}s.")
                })
                .to_string();
                let extra = format!("Retry-After: {retry_after}\r\n");
                return write_bytes_with_headers(
                    stream,
                    429,
                    "application/json; charset=utf-8",
                    body_429.as_bytes(),
                    true,
                    Some("no-store"),
                    None,
                    None,
                    Some(&extra),
                );
            }
            let is_urlencoded = content_type_header
                .map(|ct| ct.to_ascii_lowercase().contains("application/x-www-form-urlencoded"))
                .unwrap_or(false);
            let (form_name, name, email, message, source_slug, hp) = if is_urlencoded {
                let raw = std::str::from_utf8(body).unwrap_or("");
                let mut fields: HashMap<String, String> = HashMap::new();
                for pair in raw.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    fields.insert(percent_decode(k), percent_decode(v));
                }
                (
                    fields.get("form_name").cloned().unwrap_or_else(|| "contact".to_string()),
                    fields.get("name").cloned().unwrap_or_default(),
                    fields.get("email").cloned().unwrap_or_default(),
                    fields.get("message").cloned().unwrap_or_default(),
                    fields.get("source_slug").cloned().unwrap_or_else(|| "/".to_string()),
                    fields.get("_hp").cloned().unwrap_or_default(),
                )
            } else {
                let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                (
                    v.get("form_name").and_then(|s| s.as_str()).unwrap_or("contact").to_string(),
                    v.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    v.get("email").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    v.get("message").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    v.get("source_slug").and_then(|s| s.as_str()).unwrap_or("/").to_string(),
                    v.get("_hp").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                )
            };
            // Honeypot spam trap: reject if hidden `_hp` field is non-empty
            if !hp.trim().is_empty() {
                return write_text(stream, 400, "application/json; charset=utf-8", r#"{"status":"error","error":"Invalid submission"}"#, true, None);
            }
            match storage.save_form_submission(&form_name, &name, &email, &message, &source_slug) {
                Ok(sub) => {
                    dispatch_webhooks_async(
                        Arc::clone(&storage),
                        "form.submitted",
                        json!({
                            "id": sub.id,
                            "form_name": sub.form_name,
                            "name": sub.name,
                            "email": sub.email,
                            "source_slug": sub.source_slug
                        }),
                    );
                    if is_urlencoded {
                        let safe_slug = if source_slug.starts_with('/')
                            && !source_slug.starts_with("//")
                            && !source_slug.bytes().any(|b| b < 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
                        {
                            source_slug.as_str()
                        } else {
                            "/"
                        };
                        let safe_form: String = form_name
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .collect();
                        let safe_form = if safe_form.is_empty() { "contact".to_string() } else { safe_form };
                        let loc = format!("{safe_slug}?submitted={safe_form}#form-{safe_form}");
                        let hdr = format!(
                            "HTTP/1.1 303 See Other\r\nLocation: {loc}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        stream.write_all(hdr.as_bytes()).and_then(|_| stream.flush())
                    } else {
                        write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "submission_id": sub.id }).to_string(), true, None)
                    }
                }
                Err(e) => write_text(stream, 400, "application/json; charset=utf-8", &json!({ "status": "error", "error": e }).to_string(), true, None),
            }
        }
        ("GET", "/api/v1/forms/submissions") => {
            let submissions = storage.list_form_submissions(100).unwrap_or_default();
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "submissions": submissions }).to_string(), true, None)
        }
        ("DELETE", "/api/v1/forms/submissions") => {
            let id = query.get("id").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let deleted = storage.delete_form_submission(id).unwrap_or(false);
            write_text(stream, 200, "application/json; charset=utf-8", &json!({ "status": "ok", "deleted": deleted }).to_string(), true, None)
        }
        ("GET", "/api/v1/ai/status") => {
            let status_json = ai::probe_sidecars(cfg);
            write_text(stream, 200, "application/json; charset=utf-8", &status_json.to_string(), true, None)
        }
        ("POST", "/api/v1/ai/grammar") => {
            let Some(_slot) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
                return write_ai_busy(stream);
            };
            match ai::run_grammar_check(cfg, body) {
                Ok(resp) => write_text(stream, 200, "application/json; charset=utf-8", &resp.to_string(), true, None),
                Err(err) => write_text(stream, err.status_code(), "application/json; charset=utf-8", &json!({ "status": "error", "error": err.message() }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/ai/rewrite") => {
            let Some(_slot) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
                return write_ai_busy(stream);
            };
            match ai::run_rewrite(cfg, body) {
                Ok(resp) => write_text(stream, 200, "application/json; charset=utf-8", &resp.to_string(), true, None),
                Err(err) => write_text(stream, err.status_code(), "application/json; charset=utf-8", &json!({ "status": "error", "error": err.message() }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/ai/detect") => {
            let Some(_slot) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
                return write_ai_busy(stream);
            };
            match ai::run_ai_detect(cfg, body) {
                Ok(resp) => write_text(stream, 200, "application/json; charset=utf-8", &resp.to_string(), true, None),
                Err(err) => write_text(stream, err.status_code(), "application/json; charset=utf-8", &json!({ "status": "error", "error": err.message() }).to_string(), true, None),
            }
        }
        ("POST", "/api/v1/ai/tts") => {
            let Some(_slot) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
                return write_ai_busy(stream);
            };
            match ai::run_tts_synthesize(cfg, &storage, body) {
                Ok(resp) => {
                    if let Some(asset) = resp.get("asset") {
                        let url = asset.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        let id = asset.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let filename = asset.get("filename").and_then(|v| v.as_str()).unwrap_or("");
                        let dur = resp.get("duration_sec").and_then(|v| v.as_u64()).unwrap_or(0);
                        log_audit(&storage, identity, "ai.tts_generated", url, &format!("duration={dur}s"));
                        dispatch_webhooks_async(
                            Arc::clone(&storage),
                            "media.created",
                            json!({ "id": id, "url": url, "filename": filename, "folder": "/audio" }),
                        );
                    }
                    write_text(stream, 200, "application/json; charset=utf-8", &resp.to_string(), true, None)
                }
                Err(err) => write_text(stream, err.status_code(), "application/json; charset=utf-8", &json!({ "status": "error", "error": err.message() }).to_string(), true, None),
            }
        }
        _ => write_text(stream, 404, "application/json; charset=utf-8", r#"{"status":"error","error":"API route not found"}"#, true, None),
    }
}

fn write_cached_text(
    stream: &mut TcpStream,
    content_type: &str,
    body: &str,
    if_none_match: &str,
    noindex: bool,
) -> Result<(), std::io::Error> {
    let etag = fnv1a_etag(body.as_bytes());
    if !if_none_match.is_empty() && if_none_match.trim() == etag {
        let hdr = format!("HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nConnection: close\r\n\r\n");
        stream.write_all(hdr.as_bytes())?;
        return stream.flush();
    }
    write_text(stream, 200, content_type, body, noindex, Some(&etag))
}

fn write_ai_busy(stream: &mut TcpStream) -> Result<(), std::io::Error> {
    let body = r#"{"status":"error","error":"Assistant is busy. Please retry in a moment."}"#;
    let hdr = format!(
        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json; charset=utf-8\r\nRetry-After: 3\r\nCache-Control: no-store\r\nX-Robots-Tag: noindex, nofollow\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn write_text(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    noindex: bool,
    etag: Option<&str>,
) -> Result<(), std::io::Error> {
    write_bytes_ext(stream, status, content_type, body.as_bytes(), noindex, None, etag, None)
}

fn write_text_with_cookie(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &str,
    noindex: bool,
    set_cookie: Option<&str>,
) -> Result<(), std::io::Error> {
    write_bytes_ext(stream, status, content_type, body.as_bytes(), noindex, None, None, set_cookie)
}

fn write_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    noindex: bool,
    cache_control: Option<&str>,
    etag: Option<&str>,
) -> Result<(), std::io::Error> {
    write_bytes_ext(stream, status, content_type, body, noindex, cache_control, etag, None)
}

#[allow(clippy::too_many_arguments)]
fn write_bytes_ext(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    noindex: bool,
    cache_control: Option<&str>,
    etag: Option<&str>,
    set_cookie: Option<&str>,
) -> Result<(), std::io::Error> {
    write_bytes_with_headers(
        stream,
        status,
        content_type,
        body,
        noindex,
        cache_control,
        etag,
        set_cookie,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_bytes_with_headers(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    noindex: bool,
    cache_control: Option<&str>,
    etag: Option<&str>,
    set_cookie: Option<&str>,
    extra_headers: Option<&str>,
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let robots_hdr = if noindex { "X-Robots-Tag: noindex, nofollow\r\n" } else { "" };
    let etag_hdr = etag.map(|e| format!("ETag: {e}\r\n")).unwrap_or_default();
    let cookie_hdr = set_cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();
    let cc_hdr = cache_control
        .map(|c| format!("Cache-Control: {c}\r\n"))
        .unwrap_or_else(|| "Cache-Control: no-cache\r\n".to_string());
    let json_sec_hdr = if extra_headers.is_none() && content_type.starts_with("application/json") {
        "X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n"
    } else {
        ""
    };
    let extra_hdr = extra_headers.unwrap_or("");
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{robots_hdr}{etag_hdr}{cookie_hdr}{cc_hdr}X-Content-Type-Options: nosniff\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n{json_sec_hdr}{extra_hdr}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::config::parse_trusted_proxies;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    fn make_temp_test_env(is_prod: bool, trusted_proxies: Vec<IpAddr>) -> (CmsConfig, Arc<CmsStorage>, std::path::PathBuf) {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, AtomicOrdering::SeqCst);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("zeeml_cms_http_test_{pid}_{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        let storage = Arc::new(CmsStorage::open(&dir).expect("open temp storage"));
        let cfg = CmsConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            is_prod,
            site_url: "https://cms.example.com".to_string(),
            site_name: "Test CMS".to_string(),
            data_dir: dir.clone(),
            admin_ui_dir: dir.join("admin_ui"),
            dev_ui_from_disk: false,
            max_concurrent_conns: 16,
            socket_timeout_secs: 5,
            trusted_proxies,
            api_token: None,
            ai_sidecar_url: None,
            ai_api_key: None,
            tts_sidecar_url: None,
            tts_api_key: None,
            ai_timeout_secs: 45,
            tts_timeout_secs: 90,
            ai_max_concurrent: 2,
            mcp_enabled: true,
            update_manifest_url: "https://releases.zeeml.com/cms/releases.json".to_string(),
            update_pubkey_hex: None,
            access_log_paths: Vec::new(),
            access_log_poll_secs: 15,
            bot_ip_sync_enabled: false,
        };
        (cfg, storage, dir)
    }

    fn send_raw_http(cfg: &CmsConfig, storage: Arc<CmsStorage>, raw_req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");
        let cfg_clone = cfg.clone();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _ = handle_connection(stream, &cfg_clone, storage);
        });
        let mut client = TcpStream::connect(addr).expect("connect");
        client.write_all(raw_req.as_bytes()).expect("write request");
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).expect("read response");
        let _ = handle.join();
        String::from_utf8_lossy(&resp).to_string()
    }

    #[test]
    fn parse_trusted_proxies_handles_ipv4_ipv6_and_invalid_entries() {
        let parsed = parse_trusted_proxies("127.0.0.1, ::1, not-an-ip, , 10.0.0.5");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed[1], "::1".parse::<IpAddr>().unwrap());
        assert_eq!(parsed[2], "10.0.0.5".parse::<IpAddr>().unwrap());
        assert!(parse_trusted_proxies("").is_empty());
    }

    #[test]
    fn read_only_token_blocked_from_audit_logs() {
        let tok = ApiToken {
            id: "tok_1".to_string(),
            name: "Frontend Read".to_string(),
            description: String::new(),
            scope: "read_only".to_string(),
            permissions: vec![],
            token_hash: String::new(),
            token_prefix: "zml_".to_string(),
            created_at_epoch_sec: 0,
            expires_at_epoch_sec: None,
            last_used_at_epoch_sec: None,
        };
        assert_eq!(required_permission("GET", "/api/v1/audit-logs"), "admin:full");
        assert!(!token_allows(&tok, "GET", "/api/v1/audit-logs"));
        assert!(token_allows(&tok, "GET", "/api/v1/entries"));
    }

    #[test]
    fn rbac_role_matrix_enforces_least_privilege() {
        assert!(role_allows("super_admin", "POST", "/api/v1/users"));
        assert!(role_allows("super_admin", "POST", "/api/v1/system/updates/apply"));
        assert!(!role_allows("editor", "POST", "/api/v1/users"));
        assert!(!role_allows("editor", "GET", "/api/v1/tokens"));
        assert!(!role_allows("editor", "POST", "/api/v1/system/updates/apply"));
        assert!(role_allows("editor", "POST", "/api/v1/entries"));
        assert!(role_allows("author", "POST", "/api/v1/entries"));
        assert!(!role_allows("author", "DELETE", "/api/v1/entries"));
        assert!(!role_allows("author", "GET", "/api/v1/audit-logs"));
        assert!(!role_allows("author", "POST", "/api/v1/webhooks"));
        assert!(!role_allows("unknown_role", "GET", "/api/v1/entries"));
    }

    #[test]
    fn login_rate_limiter_dual_bucket_isolates_nat_users_and_caps_ip_spray() {
        let limiter = LoginRateLimiter::new();
        let ip_key = "ip:203.0.113.9";
        let pair_a = "pair:203.0.113.9:alice@example.com";
        let pair_b = "pair:203.0.113.9:bob@example.com";

        // 5 failures for Alice locks Alice's pair bucket
        for _ in 0..4 {
            limiter.record_failure(&[pair_a, ip_key]);
            assert!(limiter.check_locked(&[(pair_a, 5), (ip_key, 20)]).is_none());
        }
        limiter.record_failure(&[pair_a, ip_key]);
        assert!(limiter.check_locked(&[(pair_a, 5), (ip_key, 20)]).is_some());

        // Bob on the same office NAT IP is NOT locked out
        assert!(limiter.check_locked(&[(pair_b, 5), (ip_key, 20)]).is_none());

        // Clearing Alice's pair key unlocks Alice
        limiter.clear_key(pair_a);
        assert!(limiter.check_locked(&[(pair_a, 5), (ip_key, 20)]).is_none());

        // 15 more failures across distinct emails (total 20 on IP) locks the IP bucket
        for i in 0..15 {
            let p = format!("pair:203.0.113.9:spray{i}@example.com");
            limiter.record_failure(&[p.as_str(), ip_key]);
        }
        assert!(limiter.check_locked(&[(pair_b, 5), (ip_key, 20)]).is_some());
    }

    #[test]
    fn proxy_ip_resolution_requires_explicit_trusted_proxies_and_uses_rightmost_xff() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let proxy2: IpAddr = "10.0.0.2".parse().unwrap();
        let ext: IpAddr = "198.51.100.42".parse().unwrap();

        // Default empty trusted_proxies: loopback proxy headers MUST be ignored
        assert_eq!(
            resolve_client_ip(Some(lo), &[], Some("203.0.113.10"), Some("203.0.113.20"), Some("203.0.113.30"), None),
            "127.0.0.1"
        );

        // With explicit trusted proxy: CF-Connecting-IP wins over X-Real-IP and spoofed XFF
        let trusted = vec![lo, proxy2];
        assert_eq!(
            resolve_client_ip(Some(lo), &trusted, Some("1.2.3.4, 203.0.113.55"), Some("203.0.113.20"), Some("66.249.66.1"), None),
            "66.249.66.1"
        );

        // Without CF-Connecting-IP: X-Real-IP wins over spoofed XFF
        assert_eq!(
            resolve_client_ip(Some(lo), &trusted, Some("1.2.3.4, 203.0.113.55"), Some("203.0.113.20"), None, None),
            "203.0.113.20"
        );

        // Rightmost untrusted hop in XFF defeats leftmost client spoofing
        assert_eq!(
            resolve_client_ip(Some(lo), &trusted, Some("1.2.3.4, 203.0.113.55, 10.0.0.2"), None, None, None),
            "203.0.113.55"
        );

        // External untrusted peer can never spoof CF-Connecting-IP, XFF, or X-Real-IP
        assert_eq!(
            resolve_client_ip(Some(ext), &trusted, Some("1.2.3.4"), Some("5.6.7.8"), Some("66.249.66.1"), None),
            "198.51.100.42"
        );
    }

    #[test]
    fn http_seo_ingest_token_is_strictly_scoped() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_view, raw_token) = storage
            .create_api_token("CF Worker", "Edge bot log forwarder", "custom", vec!["seo:ingest".to_string()], None)
            .expect("create seo:ingest token");

        // Allowed: POST /api/v1/seo/logs/ingest
        let body = r#"{"events":[{"ip":"66.249.66.1","user_agent":"Googlebot/2.1","path":"/","status":200,"source":"cloudflare_worker","cache_status":"HIT"}]}"#;
        let ingest_req = format!(
            "POST /api/v1/seo/logs/ingest HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {raw_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let ingest_resp = send_raw_http(&cfg, Arc::clone(&storage), &ingest_req);
        assert!(ingest_resp.starts_with("HTTP/1.1 200 OK"), "ingest resp: {ingest_resp}");
        assert!(ingest_resp.contains("\"ingested_crawler_events\":1"));

        // Denied: POST /api/v1/entries
        let entry_body = "{}";
        let write_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {raw_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{entry_body}",
            entry_body.len()
        );
        let write_resp = send_raw_http(&cfg, Arc::clone(&storage), &write_req);
        assert!(write_resp.starts_with("HTTP/1.1 403 Forbidden"), "write resp: {write_resp}");

        // Denied: GET /api/v1/users
        let users_req = format!(
            "GET /api/v1/users HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {raw_token}\r\n\r\n"
        );
        let users_resp = send_raw_http(&cfg, Arc::clone(&storage), &users_req);
        assert!(users_resp.starts_with("HTTP/1.1 403 Forbidden"), "users resp: {users_resp}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_prod_mode_fails_closed_on_anonymous_write() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let req = "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let resp = send_raw_http(&cfg, storage, req);
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "got: {resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_csrf_blocks_cross_origin_write() {
        let (cfg, storage, dir) = make_temp_test_env(false, vec![]);
        let req = "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let resp = send_raw_http(&cfg, storage, req);
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
        assert!(resp.contains("CSRF guard"), "got: {resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_rejects_oversized_body_with_413() {
        let (cfg, storage, dir) = make_temp_test_env(false, vec![]);
        let req = "POST /api/v1/entries HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 999999999\r\n\r\n";
        let resp = send_raw_http(&cfg, storage, req);
        assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"), "got: {resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_media_supports_206_partial_and_416_out_of_range() {
        let (cfg, storage, dir) = make_temp_test_env(false, vec![]);
        let asset = storage
            .save_media_in_folder("sample.pdf", "application/pdf", "", "", "/", b"%PDF-1.4\n1")
            .expect("save media");

        let req_206 = format!(
            "GET /media/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-3\r\n\r\n",
            asset.id
        );
        let resp_206 = send_raw_http(&cfg, Arc::clone(&storage), &req_206);
        assert!(resp_206.starts_with("HTTP/1.1 206 Partial Content"), "got: {resp_206}");
        assert!(resp_206.contains("Content-Range: bytes 0-3/10"), "got: {resp_206}");
        assert!(resp_206.ends_with("\r\n\r\n%PDF"), "got: {resp_206}");

        let req_416 = format!(
            "GET /media/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=99-120\r\n\r\n",
            asset.id
        );
        let resp_416 = send_raw_http(&cfg, storage, &req_416);
        assert!(resp_416.starts_with("HTTP/1.1 416 Range Not Satisfiable"), "got: {resp_416}");
        assert!(resp_416.contains("Content-Range: bytes */10"), "got: {resp_416}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_login_lockout_returns_429_and_respects_trusted_proxy_ip() {
        let trusted = parse_trusted_proxies("127.0.0.1");
        let (cfg, storage, dir) = make_temp_test_env(true, trusted);
        storage
            .create_first_admin("Admin", "locktest@example.com", "CorrectHorseBattery99!")
            .expect("seed admin");

        let bad_body = r#"{"email":"locktest@example.com","password":"wrong-password"}"#;
        let bad_req = format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: cms.example.com\r\nX-Real-IP: 198.51.100.77\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        );
        for _ in 0..5 {
            let r = send_raw_http(&cfg, Arc::clone(&storage), &bad_req);
            assert!(r.starts_with("HTTP/1.1 401 Unauthorized"), "got: {r}");
        }
        // 6th attempt from same X-Real-IP + email must return 429 with Retry-After
        let locked = send_raw_http(&cfg, Arc::clone(&storage), &bad_req);
        assert!(locked.starts_with("HTTP/1.1 429 Too Many Requests"), "got: {locked}");
        assert!(locked.contains("Retry-After:"), "got: {locked}");

        // Another user on a different real IP behind the same Nginx loopback must NOT be locked out
        let other_body = r#"{"email":"locktest@example.com","password":"CorrectHorseBattery99!"}"#;
        let other_req = format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: cms.example.com\r\nX-Real-IP: 198.51.100.88\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{other_body}",
            other_body.len()
        );
        let ok_resp = send_raw_http(&cfg, storage, &other_req);
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
        assert!(ok_resp.contains("Set-Cookie: zcms_session="), "got: {ok_resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_redirect_blocks_crlf_injection_and_serves_valid_301() {
        let (cfg, storage, dir) = make_temp_test_env(false, vec![]);
        // Storage layer must reject CRLF header injection outright
        let crlf_res = storage.put_redirect(&RedirectRule {
            from_path: "/evil-redir".to_string(),
            to_path: "/new-page\r\nSet-Cookie: evil=1".to_string(),
            status_code: 301,
        });
        assert!(crlf_res.is_err(), "CRLF redirect must be rejected at storage layer");

        // Valid redirect must serve clean 301 Location header
        storage
            .put_redirect(&RedirectRule {
                from_path: "/old-page".to_string(),
                to_path: "/new-page".to_string(),
                status_code: 301,
            })
            .expect("put valid redirect");

        let req = "GET /old-page HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let resp = send_raw_http(&cfg, storage, req);
        assert!(resp.starts_with("HTTP/1.1 301 Moved Permanently"), "got: {resp}");
        assert!(resp.contains("Location: /new-page\r\n"), "got: {resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_read_only_token_blocked_from_audit_logs_live() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, plain_tok) = storage
            .create_api_token("Reader", "Frontend", "read_only", vec![], None)
            .expect("create read_only token");

        let req_audit = format!(
            "GET /api/v1/audit-logs HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {plain_tok}\r\n\r\n"
        );
        let resp_audit = send_raw_http(&cfg, Arc::clone(&storage), &req_audit);
        assert!(resp_audit.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp_audit}");

        let req_entries = format!(
            "GET /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {plain_tok}\r\n\r\n"
        );
        let resp_entries = send_raw_http(&cfg, storage, &req_entries);
        assert!(resp_entries.starts_with("HTTP/1.1 200 OK"), "got: {resp_entries}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn encode_test_b64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    fn make_test_wav_b64() -> String {
        let samples: Vec<i16> = (0..2400).map(|i| if i % 2 == 0 { 400 } else { -400 }).collect();
        let mut pcm = Vec::with_capacity(samples.len() * 2);
        for s in samples {
            pcm.extend_from_slice(&s.to_le_bytes());
        }
        let mut wav = Vec::with_capacity(44 + pcm.len());
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&((36 + pcm.len()) as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&24000u32.to_le_bytes());
        wav.extend_from_slice(&48000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
        wav.extend_from_slice(&pcm);
        encode_test_b64(&wav)
    }

    #[test]
    fn http_ai_and_tts_sidecars_end_to_end_and_hardening() {
        // Spawn mock M33 + M42 server on loopback
        let mock_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ai");
        let mock_addr = mock_listener.local_addr().expect("mock addr");
        let mock_url = format!("http://{mock_addr}");
        let wav_b64 = make_test_wav_b64();
        let wav_b64_clone = wav_b64.clone();
        let seen_routes = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_routes);
        let saw_auth_key = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let auth_clone = Arc::clone(&saw_auth_key);

        let mock_handle = std::thread::spawn(move || {
            for _ in 0..6 {
                let Ok((mut s, _)) = mock_listener.accept() else { break };
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() { continue; }
                let mut cl = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() { break; }
                    if line.trim().is_empty() { break; }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            cl = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("authorization")
                            && v.trim() == "Bearer secret-sidecar-key"
                        {
                            auth_clone.store(true, Ordering::SeqCst);
                        }
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 { let _ = reader.read_exact(&mut body); }
                let req_path = first.split_whitespace().nth(1).unwrap_or("/");
                if req_path == "/api/triangulum/routes" {
                    let resp_body = r#"{"status":"ok"}"#;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
                    let _ = s.write_all(r.as_bytes());
                } else if req_path == "/health" {
                    let resp_body = r#"{"status":"ok","ready":true}"#;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
                    let _ = s.write_all(r.as_bytes());
                } else if req_path == "/api/triangulum/tool" {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    if let Some(rt) = v.get("route").and_then(|x| x.as_str()) {
                        seen_clone.lock().unwrap().push(rt.to_string());
                    }
                    let resp_body = r#"{"handled":true,"text":"This sentence reads cleanly now."}"#;
                    // Return chunked transfer to verify chunked decoding
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{resp_body}\r\n0\r\n\r\n", resp_body.len());
                    let _ = s.write_all(r.as_bytes());
                } else if req_path == "/api/triangulum/detect" {
                    let resp_body = r#"{"handled":true,"ai_probability":24.5,"explanation":"Natural phrasing from M33.","sentences":[{"text":"This is human prose.","ai_probability":20.0}]}"#;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
                    let _ = s.write_all(r.as_bytes());
                } else if req_path == "/api/synthesize" {
                    let resp_body = format!(r#"{{"status":"ok","m42_wav_b64":"{wav_b64_clone}"}}"#);
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
                    let _ = s.write_all(r.as_bytes());
                }
            }
        });

        let (mut cfg, storage, dir) = make_temp_test_env(true, vec![]);
        cfg.ai_sidecar_url = Some(mock_url.clone());
        cfg.ai_api_key = Some("secret-sidecar-key".to_string());
        cfg.tts_sidecar_url = Some(mock_url.clone());
        cfg.tts_api_key = Some("secret-sidecar-key".to_string());

        // Role & permission checks
        assert!(role_allows("author", "POST", "/api/v1/ai/grammar"));
        assert!(role_allows("author", "POST", "/api/v1/ai/rewrite"));
        assert!(role_allows("author", "POST", "/api/v1/ai/detect"));
        assert!(role_allows("author", "POST", "/api/v1/ai/tts"));
        assert_eq!(required_permission("POST", "/api/v1/ai/tts"), "media:write");
        assert!(is_sensitive_admin_get("/api/v1/ai/status"));

        // Anonymous request blocked in prod mode
        let anon_req = "GET /api/v1/ai/status HTTP/1.1\r\nHost: cms.example.com\r\n\r\n";
        let anon_resp = send_raw_http(&cfg, Arc::clone(&storage), anon_req);
        assert!(anon_resp.starts_with("HTTP/1.1 401 Unauthorized"), "got: {anon_resp}");

        // Read-only token blocked from POST /api/v1/ai/grammar
        let (_, ro_tok) = storage
            .create_api_token("RO", "Read", "read_only", vec![], None)
            .expect("create ro token");
        let ro_body = r#"{"text":"This sentense has typo."}"#;
        let ro_req = format!("POST /api/v1/ai/grammar HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {ro_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ro_body}", ro_body.len());
        let ro_resp = send_raw_http(&cfg, Arc::clone(&storage), &ro_req);
        assert!(ro_resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {ro_resp}");

        // Full token exercises all 5 endpoints
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");

        // 1. Status probe (never leaks URL or bearer key)
        let st_req = format!("GET /api/v1/ai/status HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n");
        let st_resp = send_raw_http(&cfg, Arc::clone(&storage), &st_req);
        assert!(st_resp.starts_with("HTTP/1.1 200 OK"), "got: {st_resp}");
        assert!(st_resp.contains(r#""reachable":true"#), "got: {st_resp}");
        assert!(!st_resp.contains(&mock_url), "status must not leak URL");
        assert!(!st_resp.contains("secret-sidecar-key"), "status must not leak key");

        // 2. Grammar (chunked upstream response)
        let g_body = r#"{"text":"This sentense need fix."}"#;
        let g_req = format!("POST /api/v1/ai/grammar HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{g_body}", g_body.len());
        let g_resp = send_raw_http(&cfg, Arc::clone(&storage), &g_req);
        assert!(g_resp.starts_with("HTTP/1.1 200 OK"), "got: {g_resp}");
        assert!(g_resp.contains("This sentence reads cleanly now."), "got: {g_resp}");
        assert!(g_resp.contains("word_diff"), "got: {g_resp}");

        // 3. Rewrite natural -> /ai-humanizer
        let rw_body = r#"{"text":"This is robotic phrasing.","mode":"natural"}"#;
        let rw_req = format!("POST /api/v1/ai/rewrite HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rw_body}", rw_body.len());
        let rw_resp = send_raw_http(&cfg, Arc::clone(&storage), &rw_req);
        assert!(rw_resp.starts_with("HTTP/1.1 200 OK"), "got: {rw_resp}");
        assert!(rw_resp.contains(r#""mode":"natural""#), "got: {rw_resp}");

        // 4. Detect (scrubs internal names)
        let d_body = r#"{"text":"This is a clean sample sentence written for testing."}"#;
        let d_req = format!("POST /api/v1/ai/detect HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{d_body}", d_body.len());
        let d_resp = send_raw_http(&cfg, Arc::clone(&storage), &d_req);
        assert!(d_resp.starts_with("HTTP/1.1 200 OK"), "got: {d_resp}");
        assert!(d_resp.contains("Likely Human-Written"), "got: {d_resp}");
        assert!(!d_resp.contains("M33"), "internal codename must be scrubbed: {d_resp}");

        // 5. TTS saves valid WAV in MediaStore
        let tts_body = r#"{"title":"Demo","slug":"/demo","text":"Hello readers, welcome to the audio version of this guide.","voice_id":"orion_heart_f","speed":1.0}"#;
        let tts_req = format!("POST /api/v1/ai/tts HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{tts_body}", tts_body.len());
        let tts_resp = send_raw_http(&cfg, Arc::clone(&storage), &tts_req);
        assert!(tts_resp.starts_with("HTTP/1.1 200 OK"), "got: {tts_resp}");
        assert!(tts_resp.contains("/media/"), "got: {tts_resp}");
        assert!(tts_resp.contains(".wav"), "got: {tts_resp}");

        let _ = mock_handle.join();
        assert!(saw_auth_key.load(Ordering::SeqCst), "Bearer API key must be forwarded");
        let routes = seen_routes.lock().unwrap().clone();
        assert_eq!(routes, vec!["/grammar-checker", "/ai-humanizer"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_ai_status_fails_open_when_unconfigured() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");
        let req = format!("GET /api/v1/ai/status HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n");
        let resp = send_raw_http(&cfg, Arc::clone(&storage), &req);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains(r#""configured":false"#), "got: {resp}");
        assert!(resp.contains(r#""reachable":false"#), "got: {resp}");

        let g_body = r#"{"text":"Check this sentence."}"#;
        let g_req = format!("POST /api/v1/ai/grammar HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{g_body}", g_body.len());
        let g_resp = send_raw_http(&cfg, storage, &g_req);
        assert!(g_resp.starts_with("HTTP/1.1 503 Service Unavailable"), "got: {g_resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_page_templates_crud_blocks_builtins_and_xss() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");

        // GET returns all 6 built-in archetypes
        let get_req = format!("GET /api/v1/page-templates HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n");
        let get_resp = send_raw_http(&cfg, Arc::clone(&storage), &get_req);
        assert!(get_resp.starts_with("HTTP/1.1 200 OK"), "got: {get_resp}");
        assert!(get_resp.contains(r#""editorial""#) && get_resp.contains(r#""docs-toc""#));

        // Block overwriting built-in ID
        let bad_id = r#"{"id":"editorial","name":"Hack","archetype":"brief"}"#;
        let bad_req = format!("POST /api/v1/page-templates HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_id}", bad_id.len());
        let bad_resp = send_raw_http(&cfg, Arc::clone(&storage), &bad_req);
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {bad_resp}");

        // Block XSS HTML/CSS inside custom page template
        let xss_tpl = r#"{"id":"evil-layout","name":"Evil","archetype":"brief","scoped_css":"</style><script>alert(1)</script>"}"#;
        let xss_req = format!("POST /api/v1/page-templates HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{xss_tpl}", xss_tpl.len());
        let xss_resp = send_raw_http(&cfg, Arc::clone(&storage), &xss_req);
        assert!(xss_resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {xss_resp}");

        // Create valid custom template
        let ok_tpl = r#"{"id":"release-note","name":"Release Note","description":"Compact changelog layout","archetype":"brief","schema_type":"Article","overrides":{"max_width_px":720,"hide_footer":true}}"#;
        let ok_req = format!("POST /api/v1/page-templates HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ok_tpl}", ok_tpl.len());
        let ok_resp = send_raw_http(&cfg, Arc::clone(&storage), &ok_req);
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");

        // Block deleting built-in template
        let del_bi = format!("DELETE /api/v1/page-templates?id=brief HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n");
        let del_bi_resp = send_raw_http(&cfg, Arc::clone(&storage), &del_bi);
        assert!(del_bi_resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {del_bi_resp}");

        // Delete custom template cleanly
        let del_ok = format!("DELETE /api/v1/page-templates?id=release-note HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n");
        let del_ok_resp = send_raw_http(&cfg, storage, &del_ok);
        assert!(del_ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {del_ok_resp}");
        assert!(del_ok_resp.contains(r#""deleted":true"#));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_post_entries_autofills_server_managed_fields() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");

        // 1. Minimal payload omits id, collection, status, canonical_path, blocks, published_at, updated_at
        let minimal_body = r#"{"slug":"/api-minimal","seo":{"title":"Minimal API Page","description":"Server fills id, timestamps, collection, status, canonical_path, and blocks."}}"#;
        let minimal_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{minimal_body}",
            minimal_body.len()
        );
        let minimal_resp = send_raw_http(&cfg, Arc::clone(&storage), &minimal_req);
        assert!(minimal_resp.starts_with("HTTP/1.1 200 OK"), "got: {minimal_resp}");
        let body_str = minimal_resp.split("\r\n\r\n").nth(1).expect("http body");
        let parsed: Value = serde_json::from_str(body_str).expect("valid json");
        let gen_id = parsed["id"].as_str().expect("id string").to_string();
        let gen_pub = parsed["entry"]["published_at"].as_str().expect("published_at").to_string();
        let gen_upd = parsed["entry"]["updated_at"].as_str().expect("updated_at").to_string();
        assert!(gen_id.starts_with("entry-api-minimal-"), "id={gen_id}");
        assert!(!gen_pub.is_empty(), "published_at should be set");
        assert!(!gen_upd.is_empty(), "updated_at should be set");
        assert_eq!(parsed["entry"]["seo"]["canonical_path"], "/api-minimal");
        assert_eq!(parsed["entry"]["collection"], "pages");
        assert_eq!(parsed["entry"]["status"], "draft");

        let stored = storage
            .get_entry_by_slug("/api-minimal")
            .expect("get entry")
            .expect("entry exists");
        assert_eq!(stored.id, gen_id);
        assert_eq!(stored.published_at, gen_pub);
        assert_eq!(stored.seo.canonical_path, "/api-minimal");
        assert_eq!(stored.collection, "pages");
        assert_eq!(stored.status, EntryStatus::Draft);
        assert!(stored.blocks.is_empty());

        // 2. README-style payload with collection, status, blocks, and no id/timestamps/canonical_path
        let readme_body = r#"{"collection":"posts","slug":"/api-post","status":"published","seo":{"title":"API Post","description":"README-style post created without id or timestamps."},"blocks":[{"type":"rich_text","paragraphs":["Hello from the API."]}]}"#;
        let readme_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{readme_body}",
            readme_body.len()
        );
        let readme_resp = send_raw_http(&cfg, Arc::clone(&storage), &readme_req);
        assert!(readme_resp.starts_with("HTTP/1.1 200 OK"), "got: {readme_resp}");
        let stored_post = storage
            .get_entry_by_slug("/api-post")
            .expect("get post")
            .expect("post exists");
        assert_eq!(stored_post.collection, "posts");
        assert_eq!(stored_post.status, EntryStatus::Published);
        assert_eq!(stored_post.seo.canonical_path, "/api-post");
        assert!(!stored_post.id.is_empty());
        assert!(!stored_post.published_at.is_empty());
        assert!(!stored_post.updated_at.is_empty());

        // 3. Re-POSTing existing slug without id/published_at preserves original id and published_at
        let update_body = r#"{"slug":"/api-minimal","seo":{"title":"Updated Minimal API Page","description":"Updated description while preserving server-managed id and published_at."}}"#;
        let update_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{update_body}",
            update_body.len()
        );
        let update_resp = send_raw_http(&cfg, Arc::clone(&storage), &update_req);
        assert!(update_resp.starts_with("HTTP/1.1 200 OK"), "got: {update_resp}");
        let updated = storage
            .get_entry_by_slug("/api-minimal")
            .expect("get updated")
            .expect("updated exists");
        assert_eq!(updated.id, gen_id);
        assert_eq!(updated.published_at, gen_pub);
        assert!(!updated.updated_at.is_empty());
        assert_eq!(updated.seo.title, "Updated Minimal API Page");

        // 4. Unknown fields still rejected (deny_unknown_fields preserved)
        let bad_body = r#"{"slug":"/api-bad","seo":{"title":"Bad","description":"Unknown field test."},"unknown_extra":true}"#;
        let bad_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        );
        let bad_resp = send_raw_http(&cfg, storage, &bad_req);
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {bad_resp}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_migrate_preview_commit_rollback_and_rbac() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");
        let (_, ro_tok) = storage
            .create_api_token("Reader", "RO", "read_only", vec![], None)
            .expect("create ro token");

        let pre_count = storage.list_entries().unwrap().len();
        let payload = serde_json::json!({
            "source": "wordpress_wxr",
            "raw_content": "<rss><channel><item><title>HTTP Migrated</title><link>https://old.example/2024/http-migrated/</link><content:encoded><![CDATA[<p>Migrated via HTTP endpoint cleanly.</p>]]></content:encoded><wp:post_type>post</wp:post_type><wp:status>publish</wp:status><wp:post_name>http-migrated</wp:post_name></item></channel></rss>",
            "options": { "target_collection": "posts", "status_policy": "draft", "conflict_policy": "skip", "generate_redirects": true }
        })
        .to_string();

        // 1. Read-only token denied on preview & commit
        let ro_req = format!(
            "POST /api/v1/migrate/preview HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {ro_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let ro_resp = send_raw_http(&cfg, Arc::clone(&storage), &ro_req);
        assert!(ro_resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {ro_resp}");

        // 2. Author role denied on /api/v1/migrate/commit
        assert!(!role_allows("author", "POST", "/api/v1/migrate/commit"));
        assert!(!role_allows("author", "POST", "/api/v1/migrate/preview"));
        assert!(role_allows("editor", "POST", "/api/v1/migrate/preview"));
        assert!(role_allows("super_admin", "POST", "/api/v1/migrate/commit"));

        // 3. Preview writes 0 entries
        let prev_req = format!(
            "POST /api/v1/migrate/preview HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let prev_resp = send_raw_http(&cfg, Arc::clone(&storage), &prev_req);
        assert!(prev_resp.starts_with("HTTP/1.1 200 OK"), "got: {prev_resp}");
        assert!(prev_resp.contains(r#""create_count":1"#), "got: {prev_resp}");
        assert_eq!(storage.list_entries().unwrap().len(), pre_count);

        // 4. Commit persists entry + redirect and returns snapshot_id
        let commit_req = format!(
            "POST /api/v1/migrate/commit HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let commit_resp = send_raw_http(&cfg, Arc::clone(&storage), &commit_req);
        assert!(commit_resp.starts_with("HTTP/1.1 200 OK"), "got: {commit_resp}");
        let commit_json: Value = serde_json::from_str(commit_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let snap_id = commit_json["report"]["snapshot_id"].as_str().unwrap().to_string();
        assert!(storage.get_entry_by_slug("/http-migrated").unwrap().is_some());
        assert_eq!(storage.list_redirects().unwrap().len(), 1);

        // 5. Rollback deletes imported entry & redirect and keeps pre-existing entries
        let rb_body = serde_json::json!({ "snapshot_id": snap_id }).to_string();
        let rb_req = format!(
            "POST /api/v1/migrate/rollback HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{rb_body}",
            rb_body.len()
        );
        let rb_resp = send_raw_http(&cfg, Arc::clone(&storage), &rb_req);
        assert!(rb_resp.starts_with("HTTP/1.1 200 OK"), "got: {rb_resp}");
        assert!(storage.get_entry_by_slug("/http-migrated").unwrap().is_none());
        assert!(storage.list_redirects().unwrap().is_empty());
        assert_eq!(storage.list_entries().unwrap().len(), pre_count);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_anonymous_get_hides_drafts_and_blocks_sensitive_admin_routes() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let (_, full_tok) = storage
            .create_api_token("Admin", "Full", "full_access", vec![], None)
            .expect("create full token");

        // Save a secret draft entry with editorial review_note
        let draft_body = r#"{"slug":"/secret-draft","status":"draft","review_stage":"in_review","review_note":"Confidential embargo","seo":{"title":"Secret Draft","description":"Unpublished confidential draft entry for security regression test."},"blocks":[]}"#;
        let save_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft_body}",
            draft_body.len()
        );
        let save_resp = send_raw_http(&cfg, Arc::clone(&storage), &save_req);
        assert!(save_resp.starts_with("HTTP/1.1 200 OK"), "got: {save_resp}");

        // 1. Anonymous GET /api/v1/entries must NOT expose /secret-draft or review notes
        let list_req = "GET /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\n\r\n";
        let list_resp = send_raw_http(&cfg, Arc::clone(&storage), list_req);
        assert!(list_resp.starts_with("HTTP/1.1 200 OK"), "got: {list_resp}");
        assert!(!list_resp.contains("/secret-draft"), "draft leaked in list: {list_resp}");
        assert!(!list_resp.contains("Confidential embargo"), "review_note leaked: {list_resp}");

        // 2. Anonymous GET /api/v1/entries?slug=/secret-draft -> 404
        let one_req = "GET /api/v1/entries?slug=/secret-draft HTTP/1.1\r\nHost: cms.example.com\r\n\r\n";
        let one_resp = send_raw_http(&cfg, Arc::clone(&storage), one_req);
        assert!(one_resp.starts_with("HTTP/1.1 404 Not Found"), "got: {one_resp}");

        // 3. All 4 newly guarded admin GET endpoints return 401 anonymously
        for path in [
            "/api/v1/revisions",
            "/api/v1/integrations",
            "/api/v1/theme/shell",
            "/api/v1/seo/setup-snippets",
        ] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
            let resp = send_raw_http(&cfg, Arc::clone(&storage), &req);
            assert!(
                resp.starts_with("HTTP/1.1 401 Unauthorized"),
                "{path} should be 401 anonymously, got: {resp}"
            );
            let auth_req = format!(
                "GET {path} HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n"
            );
            let auth_resp = send_raw_http(&cfg, Arc::clone(&storage), &auth_req);
            assert!(
                auth_resp.starts_with("HTTP/1.1 200 OK"),
                "{path} should be 200 with full_access token, got: {auth_resp}"
            );
        }

        // 4. Authenticated GET /api/v1/entries?slug=/secret-draft -> 200 OK
        let auth_draft = format!(
            "GET /api/v1/entries?slug=/secret-draft HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n"
        );
        let auth_draft_resp = send_raw_http(&cfg, storage, &auth_draft);
        assert!(auth_draft_resp.starts_with("HTTP/1.1 200 OK"), "got: {auth_draft_resp}");
        assert!(auth_draft_resp.contains("Confidential embargo"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_adversarial_hardening_framing_headers_rbac_and_limits() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let _owner = storage
            .create_first_admin("Owner", "owner@zeeml.test", "OwnerPass123!")
            .expect("create owner");
        let author = storage
            .create_admin_user("Writer", "writer@zeeml.test", "WriterPass123!", "author")
            .expect("create author");
        let (author_tok, _) = storage.create_session(&author, 3600).expect("author sess");
        let (_, full_tok) = storage
            .create_api_token("Full", "Admin", "full_access", vec![], None)
            .expect("full token");

        // 1. Conflicting Content-Length and CL+TE rejected with 400; standalone TE rejected with 501
        let dup_cl = "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}";
        assert!(send_raw_http(&cfg, Arc::clone(&storage), dup_cl).starts_with("HTTP/1.1 400"));
        let cl_te = "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
        assert!(send_raw_http(&cfg, Arc::clone(&storage), cl_te).starts_with("HTTP/1.1 400"));
        let te_only = "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(send_raw_http(&cfg, Arc::clone(&storage), te_only).starts_with("HTTP/1.1 501"));

        // 2. /admin emits X-Frame-Options, CSP, and Referrer-Policy
        let admin_resp = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "GET /admin HTTP/1.1\r\nHost: cms.example.com\r\n\r\n",
        );
        assert!(admin_resp.contains("X-Frame-Options: DENY"));
        assert!(admin_resp.contains("Content-Security-Policy:"));
        assert!(admin_resp.contains("Referrer-Policy: strict-origin-when-cross-origin"));

        // 3. /media PDF served with CSP sandbox + Content-Disposition: attachment
        let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF";
        let pdf_asset = storage
            .save_media_in_folder("doc.pdf", "application/pdf", "Doc", "", "/", pdf_bytes)
            .expect("save pdf");
        let pdf_resp = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            &format!("GET /media/{} HTTP/1.1\r\nHost: cms.example.com\r\n\r\n", pdf_asset.id),
        );
        assert!(pdf_resp.starts_with("HTTP/1.1 200 OK"), "got: {pdf_resp}");
        assert!(pdf_resp.contains("Content-Security-Policy: sandbox;"));
        assert!(pdf_resp.contains("Content-Disposition: attachment"));

        // 4. Cookie-authenticated write without Origin/Referer/Sec-Fetch-Site rejected by CSRF guard
        let draft_body = r#"{"slug":"/author-sched","status":"draft","publish_at":"2020-01-01T00:00:00Z","seo":{"title":"Sched","description":"Attempted author self-publish via scheduler."},"blocks":[]}"#;
        let csrf_miss = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nCookie: zcms_session={author_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft_body}",
            draft_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &csrf_miss).starts_with("HTTP/1.1 403"));

        // 5. Same-origin Author cannot self-publish via publish_at
        let author_sched = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nOrigin: https://cms.example.com\r\nCookie: zcms_session={author_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{draft_body}",
            draft_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &author_sched).starts_with("HTTP/1.1 403"));

        // 6. Rename returns 409 Conflict when destination slug already exists
        for sl in ["/src-page", "/dst-page"] {
            let b = format!(r#"{{"slug":"{sl}","status":"published","seo":{{"title":"T","description":"Valid page description for rename conflict check."}},"blocks":[]}}"#);
            let r = format!(
                "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            );
            assert!(send_raw_http(&cfg, Arc::clone(&storage), &r).starts_with("HTTP/1.1 200 OK"));
        }
        let ren_body = r#"{"old_slug":"/src-page","new_slug":"/dst-page"}"#;
        let ren_req = format!(
            "POST /api/v1/entries/rename HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ren_body}",
            ren_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &ren_req).starts_with("HTTP/1.1 409 Conflict"));

        // 7. Author cannot overwrite already-published page
        let ov_body = r#"{"slug":"/dst-page","status":"draft","seo":{"title":"Hijack","description":"Attempted author overwrite of live page."},"blocks":[]}"#;
        let ov_req = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nOrigin: https://cms.example.com\r\nCookie: zcms_session={author_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ov_body}",
            ov_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &ov_req).starts_with("HTTP/1.1 403"));

        // 8. Public forms/submit rate-limits after 10 requests per IP
        let form_body = r#"{"form_name":"contact","name":"A","email":"a@example.com","message":"hi"}"#;
        let mut saw_429 = false;
        for _ in 0..12 {
            let req = format!(
                "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{form_body}",
                form_body.len()
            );
            let resp = send_raw_http(&cfg, Arc::clone(&storage), &req);
            if resp.starts_with("HTTP/1.1 429") {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "expected 429 after burst of public form submissions");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_revoked_bearer_fails_closed_and_redirect_delete_accepts_from_path() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec![]);
        let _owner = storage
            .create_first_admin("Owner", "owner@zeeml.test", "OwnerPass123!")
            .expect("create owner");
        let (_, full_tok) = storage
            .create_api_token("Full", "Admin", "full_access", vec![], None)
            .expect("full token");
        let (ro_meta, ro_tok) = storage
            .create_api_token("RO", "Reader", "read_only", vec![], None)
            .expect("read_only token");

        // 1. Revoked Bearer token gets 401 on GET /api/v1/entries, while anonymous still gets 200
        assert!(storage.delete_api_token(&ro_meta.id).expect("revoke ro token"));
        let revoked_req = format!(
            "GET /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {ro_tok}\r\n\r\n"
        );
        let revoked_resp = send_raw_http(&cfg, Arc::clone(&storage), &revoked_req);
        assert!(revoked_resp.starts_with("HTTP/1.1 401"), "expected 401, got: {revoked_resp}");
        let anon_req = "GET /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\n\r\n";
        let anon_resp = send_raw_http(&cfg, Arc::clone(&storage), anon_req);
        assert!(anon_resp.starts_with("HTTP/1.1 200 OK"), "expected 200, got: {anon_resp}");

        // 2. Setting theme_read: false alias on public-permissions blocks anonymous GET /api/v1/theme
        let pol_body = r#"{"theme_read":false}"#;
        let pol_req = format!(
            "POST /api/v1/settings/public-permissions HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{pol_body}",
            pol_body.len()
        );
        let pol_resp = send_raw_http(&cfg, Arc::clone(&storage), &pol_req);
        assert!(pol_resp.starts_with("HTTP/1.1 200 OK"), "got: {pol_resp}");
        let theme_anon = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "GET /api/v1/theme HTTP/1.1\r\nHost: cms.example.com\r\n\r\n",
        );
        assert!(theme_anon.starts_with("HTTP/1.1 401"), "expected 401, got: {theme_anon}");

        // 3. DELETE /api/v1/redirects?from_path=/old-r2 deletes redirect so GET /old-r2 -> 404
        let red_body = r#"{"from_path":"/old-r2","to_path":"/new-r2","status_code":302}"#;
        let red_create = format!(
            "POST /api/v1/redirects HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{red_body}",
            red_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &red_create).starts_with("HTTP/1.1 200 OK"));
        let red_del = format!(
            "DELETE /api/v1/redirects?from_path=/old-r2 HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\n\r\n"
        );
        let del_resp = send_raw_http(&cfg, Arc::clone(&storage), &red_del);
        assert!(del_resp.starts_with("HTTP/1.1 200 OK"), "got: {del_resp}");
        assert!(del_resp.contains(r#""deleted":true"#), "expected deleted:true, got: {del_resp}");
        let old_get = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "GET /old-r2 HTTP/1.1\r\nHost: cms.example.com\r\n\r\n",
        );
        assert!(old_get.starts_with("HTTP/1.1 404"), "expected 404 after delete, got: {old_get}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_v13_form_urlencoded_trailing_slash_llms_full_and_custom_robots() {
        let (cfg, storage, dir) = make_temp_test_env(true, vec!["127.0.0.1".parse().unwrap()]);
        let _owner = storage
            .create_first_admin("Owner", "owner@zeeml.test", "OwnerPass123!")
            .expect("create owner");
        let (_, full_tok) = storage
            .create_api_token("Full", "Admin", "full_access", vec![], None)
            .expect("full token");

        // 1. Custom robots.txt served verbatim
        let mut layout = storage.get_site_layout().unwrap_or_default();
        layout.custom_robots_txt = "User-agent: GPTBot\nAllow: /\nUser-agent: *\nDisallow: /admin\n".to_string();
        storage.set_site_layout(&layout).expect("save layout");
        let robots_resp = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "GET /robots.txt HTTP/1.1\r\nHost: cms.example.com\r\n\r\n",
        );
        assert!(robots_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(robots_resp.contains("User-agent: GPTBot"));

        // 2. Publish /guide with ContactForm block & extra_json_ld
        let entry_body = serde_json::json!({
            "slug": "/guide",
            "status": "published",
            "seo": {
                "title": "Migration Guide",
                "description": "Step by step guide for moving your small site cleanly.",
                "extra_json_ld": { "@type": "Service", "name": "Site Migration" }
            },
            "blocks": [
                {
                    "type": "contact_form",
                    "form_name": "sales",
                    "heading": "Ask Sales",
                    "description": "Fast replies.",
                    "submit_label": "Send",
                    "success_message": "Thanks, sales received it!"
                }
            ]
        })
        .to_string();
        let post_entry = format!(
            "POST /api/v1/entries HTTP/1.1\r\nHost: cms.example.com\r\nAuthorization: Bearer {full_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{entry_body}",
            entry_body.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &post_entry).starts_with("HTTP/1.1 200 OK"));

        // 3. Trailing slash -> 301 /guide; /guide/index.md -> 301 /guide.md; /llms-txt -> 301 /llms.txt; /llms-full.txt -> 200
        let ts_resp = send_raw_http(&cfg, Arc::clone(&storage), "GET /guide/ HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(ts_resp.starts_with("HTTP/1.1 301"), "got: {ts_resp}");
        assert!(ts_resp.contains("Location: /guide\r\n"));

        let md_idx = send_raw_http(&cfg, Arc::clone(&storage), "GET /guide/index.md HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(md_idx.starts_with("HTTP/1.1 301"), "got: {md_idx}");
        assert!(md_idx.contains("Location: /guide.md\r\n"));

        let llms_alias = send_raw_http(&cfg, Arc::clone(&storage), "GET /llms-txt HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(llms_alias.starts_with("HTTP/1.1 301"));
        assert!(llms_alias.contains("Location: /llms.txt\r\n"));

        let llms_full = send_raw_http(&cfg, Arc::clone(&storage), "GET /llms-full.txt HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(llms_full.starts_with("HTTP/1.1 200 OK"));
        assert!(llms_full.contains("Migration Guide") && llms_full.contains("Ask Sales"));

        // Explicit redirect on /guide/ takes precedence over auto-301
        storage
            .put_redirect(&RedirectRule {
                from_path: "/guide/".to_string(),
                to_path: "/custom-guide".to_string(),
                status_code: 302,
            })
            .expect("put redirect");
        let exp_red = send_raw_http(&cfg, Arc::clone(&storage), "GET /guide/ HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(exp_red.starts_with("HTTP/1.1 302"));
        assert!(exp_red.contains("Location: /custom-guide\r\n"));

        // 4. Native HTML form-urlencoded submit -> 303 + stored submission + confirmation banner + open redirect blocked + honeypot blocked
        let form_ok = "form_name=sales&name=Ada+Lovelace&email=ada%40example.com&message=Need+migration&source_slug=%2Fguide&_hp=";
        let req_ok = format!(
            "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nX-Forwarded-For: 203.0.113.42\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form_ok}",
            form_ok.len()
        );
        let resp_ok = send_raw_http(&cfg, Arc::clone(&storage), &req_ok);
        assert!(resp_ok.starts_with("HTTP/1.1 303"), "got: {resp_ok}");
        assert!(resp_ok.contains("Location: /guide?submitted=sales#form-sales\r\n"));

        let page_after = send_raw_http(&cfg, Arc::clone(&storage), "GET /guide?submitted=sales HTTP/1.1\r\nHost: cms.example.com\r\n\r\n");
        assert!(page_after.starts_with("HTTP/1.1 200 OK"));
        assert!(page_after.contains("Thanks, sales received it!"));
        assert!(page_after.contains("Cache-Control: no-store"));
        assert!(page_after.contains(r#""@type":"Service""#));

        // Open redirect source_slug sanitized back to "/"
        let form_evil = "form_name=sales&name=Eve&email=eve%40example.com&message=hi&source_slug=%2F%2Fevil.com&_hp=";
        let req_evil = format!(
            "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nX-Forwarded-For: 203.0.113.42\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form_evil}",
            form_evil.len()
        );
        let resp_evil = send_raw_http(&cfg, Arc::clone(&storage), &req_evil);
        assert!(resp_evil.starts_with("HTTP/1.1 303"));
        assert!(resp_evil.contains("Location: /?submitted=sales#form-sales\r\n"));

        // Honeypot blocked
        let form_bot = "form_name=sales&name=Bot&email=bot%40example.com&message=spam&source_slug=%2Fguide&_hp=gotcha";
        let req_bot = format!(
            "POST /api/v1/forms/submit HTTP/1.1\r\nHost: cms.example.com\r\nX-Forwarded-For: 203.0.113.42\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form_bot}",
            form_bot.len()
        );
        assert!(send_raw_http(&cfg, Arc::clone(&storage), &req_bot).starts_with("HTTP/1.1 400"));

        let subs = storage.list_form_submissions(10).expect("list subs");
        assert!(subs.iter().any(|s| s.name == "Ada Lovelace" && s.email == "ada@example.com"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_open_dev_mode_allows_loopback_admin_gets_and_csp_allows_google_fonts() {
        // 1. Open dev mode (is_prod = false, 0 admins, no api_token) allows loopback admin GETs
        let (dev_cfg, dev_storage, dev_dir) = make_temp_test_env(false, vec![]);
        for ep in [
            "/api/v1/system/upgrades/status",
            "/api/v1/users",
            "/api/v1/tokens",
            "/api/v1/ai/status",
        ] {
            let req = format!("GET {ep} HTTP/1.1\r\nHost: 127.0.0.1:5090\r\n\r\n");
            let resp = send_raw_http(&dev_cfg, Arc::clone(&dev_storage), &req);
            assert!(
                resp.starts_with("HTTP/1.1 200 OK"),
                "expected 200 in open dev mode for {ep}, got: {resp}"
            );
        }
        let health_resp = send_raw_http(
            &dev_cfg,
            Arc::clone(&dev_storage),
            "GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:5090\r\n\r\n",
        );
        assert!(health_resp.contains(concat!(r#""version":""#, env!("CARGO_PKG_VERSION"), r#"""#)));

        // 2. /admin CSP allows Google Fonts & removes hardcoded v1.1.0 badge
        let admin_resp = send_raw_http(
            &dev_cfg,
            Arc::clone(&dev_storage),
            "GET /admin HTTP/1.1\r\nHost: 127.0.0.1:5090\r\n\r\n",
        );
        assert!(admin_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(admin_resp.contains("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com"));
        assert!(admin_resp.contains("font-src 'self' data: https://fonts.gstatic.com"));
        assert!(admin_resp.contains("script-src 'self' 'wasm-unsafe-eval'"));
        assert!(admin_resp.contains("X-Frame-Options: DENY"));
        assert!(!admin_resp.contains(">v1.1.0<"));

        // 3. Once an admin exists (even in dev mode), anonymous admin GET fails closed with 401
        dev_storage
            .create_first_admin("Owner", "owner@zeeml.test", "OwnerPass123!")
            .expect("create owner");
        let locked_resp = send_raw_http(
            &dev_cfg,
            Arc::clone(&dev_storage),
            "GET /api/v1/system/upgrades/status HTTP/1.1\r\nHost: 127.0.0.1:5090\r\n\r\n",
        );
        assert!(locked_resp.starts_with("HTTP/1.1 401"), "got: {locked_resp}");

        // 4. Production mode with 0 admins also fails closed with 401
        let (prod_cfg, prod_storage, prod_dir) = make_temp_test_env(true, vec![]);
        let prod_resp = send_raw_http(
            &prod_cfg,
            Arc::clone(&prod_storage),
            "GET /api/v1/system/upgrades/status HTTP/1.1\r\nHost: cms.example.com\r\n\r\n",
        );
        assert!(prod_resp.starts_with("HTTP/1.1 401"), "got: {prod_resp}");

        let _ = fs::remove_dir_all(&dev_dir);
        let _ = fs::remove_dir_all(&prod_dir);
    }

    #[test]
    fn http_pending_upgrade_blocks_apply_and_reports_pending_status() {
        let (cfg, storage, dir) = make_temp_test_env(false, vec![]);
        fs::create_dir_all(dir.join("upgrades")).expect("create upgrades dir");
        let pending = crate::updater::PendingUpgrade {
            snapshot_id: "snap-1.3.1-http".to_string(),
            from_version: "1.3.1".to_string(),
            to_version: "9.9.9".to_string(),
            staged_at: 1_700_000_000,
        };
        fs::write(
            crate::updater::pending_upgrade_path(&dir),
            serde_json::to_string_pretty(&pending).expect("serialize pending"),
        )
        .expect("write pending.json");

        let status_resp = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "GET /api/v1/system/upgrades/status HTTP/1.1\r\nHost: 127.0.0.1:5090\r\n\r\n",
        );
        assert!(status_resp.starts_with("HTTP/1.1 200"), "got: {status_resp}");
        let status_body = status_resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let status_json: Value = serde_json::from_str(status_body).expect("status json");
        assert_eq!(status_json["pending_restart_version"].as_str(), Some("9.9.9"));
        assert_eq!(status_json["pending_upgrade"]["to_version"].as_str(), Some("9.9.9"));

        let apply_resp = send_raw_http(
            &cfg,
            Arc::clone(&storage),
            "POST /api/v1/system/upgrades/apply HTTP/1.1\r\nHost: 127.0.0.1:5090\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(apply_resp.starts_with("HTTP/1.1 409"), "expected 409 Conflict, got: {apply_resp}");
        assert!(apply_resp.to_lowercase().contains("restart"), "got: {apply_resp}");
        assert_eq!(crate::updater::list_snapshots(&dir).len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
