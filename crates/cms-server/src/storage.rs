use crate::crypto::{hash_password, random_hex, sha256_hex, verify_password};
use crate::guardrails::{constant_time_eq, is_ssrf_safe_ip};
use crate::media::{
    classify_media_kind, detect_image_dimensions, is_allowed_media_mime, max_bytes_for_mime,
    mime_to_ext, sanitize_media_id, verify_media_magic_bytes,
};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeeml_cms_core::{
    is_builtin_page_template_id, validate_component_schema, validate_entry, validate_page_template,
    validate_schema, Block, ComponentSchema, ContentEntry, ContentTypeSchema, CustomThemeShell,
    EntryStatus, PageTemplate, SeoMeta, SiteIntegrations, SiteLayout, StarterTemplate, ThemeTokens,
};

const ENTRIES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("entries");
const REVISIONS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("revisions");
const REDIRECTS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("redirects");
const MEDIA_TABLE: TableDefinition<&str, &str> = TableDefinition::new("media");
const SETTINGS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("settings");
const CUSTOM_TEMPLATES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("custom_templates");
const PAGE_TEMPLATES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("page_templates");
const WEBHOOKS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("webhooks");
const WEBHOOK_DELIVERIES_TABLE: TableDefinition<u64, &str> = TableDefinition::new("webhook_deliveries");
const FORMS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("form_submissions");
const ADMIN_USERS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("admin_users");
const SESSIONS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("admin_sessions");
const API_TOKENS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("api_tokens");
const SCHEMAS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("content_schemas");
const COMPONENTS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("content_components");
const AUDIT_LOGS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("audit_logs");
const TRANSFER_TOKENS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("transfer_tokens");
const CRAWL_EVENTS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("crawl_events");
const CRAWL_META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("crawl_meta");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlEvent {
    pub ts_epoch_sec: u64,
    pub path: String,
    pub status: u16,
    pub bot_family: String,
    pub ip_prefix: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub spoof_suspected: bool,
    #[serde(default = "default_crawl_source")]
    pub source: String,
    #[serde(default = "default_http_method")]
    pub method: String,
    #[serde(default)]
    pub bytes_sent: u64,
    #[serde(default)]
    pub ttfb_ms: u32,
    #[serde(default)]
    pub cache_status: String,
}

fn default_crawl_source() -> String {
    "live_middleware".to_string()
}

fn default_http_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryRevision {
    pub rev_id: u64,
    pub slug: String,
    pub saved_at_epoch_sec: u64,
    pub entry: ContentEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectRule {
    pub from_path: String,
    pub to_path: String,
    pub status_code: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaAsset {
    pub id: String,
    pub filename: String,
    pub mime: String,
    #[serde(default = "default_media_kind")]
    pub media_kind: String,
    pub width: u32,
    pub height: u32,
    pub alt: String,
    #[serde(default)]
    pub caption: String,
    #[serde(default = "default_media_folder")]
    pub folder: String,
    pub bytes_len: usize,
    pub url: String,
    pub created_at_epoch_sec: u64,
}

fn default_media_kind() -> String {
    "image".to_string()
}

fn default_media_folder() -> String {
    "/".to_string()
}

pub fn normalize_media_folder(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let parts: Vec<&str> = trimmed
        .split('/')
        .map(|s| s.trim())
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .take(4)
        .collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookHeader {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub url: String,
    pub events: Vec<String>,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub headers: Vec<WebhookHeader>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDelivery {
    pub id: u64,
    pub webhook_id: String,
    pub event: String,
    pub url: String,
    pub status_code: u16,
    pub ok: bool,
    pub latency_ms: u64,
    pub response_snippet: String,
    pub error: Option<String>,
    pub created_at_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub password_hash: String,
    pub created_at_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserPublic {
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub created_at_epoch_sec: u64,
}

impl From<&AdminUser> for AdminUserPublic {
    fn from(u: &AdminUser) -> Self {
        Self {
            id: u.id.clone(),
            email: u.email.clone(),
            name: u.name.clone(),
            role: u.role.clone(),
            created_at_epoch_sec: u.created_at_epoch_sec,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSession {
    pub token_hash: String,
    pub user_id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub created_at_epoch_sec: u64,
    pub expires_at_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// "read_only" | "full_access" | "custom"
    pub scope: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub token_prefix: String,
    pub token_hash: String,
    pub created_at_epoch_sec: u64,
    pub expires_at_epoch_sec: Option<u64>,
    pub last_used_at_epoch_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scope: String,
    pub permissions: Vec<String>,
    pub token_prefix: String,
    pub created_at_epoch_sec: u64,
    pub expires_at_epoch_sec: Option<u64>,
    pub last_used_at_epoch_sec: Option<u64>,
}

impl From<&ApiToken> for ApiTokenView {
    fn from(t: &ApiToken) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            description: t.description.clone(),
            scope: t.scope.clone(),
            permissions: t.permissions.clone(),
            token_prefix: t.token_prefix.clone(),
            created_at_epoch_sec: t.created_at_epoch_sec,
            expires_at_epoch_sec: t.expires_at_epoch_sec,
            last_used_at_epoch_sec: t.last_used_at_epoch_sec,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormSubmission {
    pub id: u64,
    pub form_name: String,
    pub name: String,
    pub email: String,
    pub message: String,
    pub source_slug: String,
    pub created_at_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicApiPolicy {
    #[serde(default = "default_true")]
    pub entries_read: bool,
    #[serde(default = "default_true")]
    pub media_read: bool,
    #[serde(default = "default_true", alias = "theme_read")]
    pub theme_layout_read: bool,
    #[serde(default = "default_true")]
    pub schemas_read: bool,
    #[serde(default = "default_true")]
    pub seo_read: bool,
    #[serde(default = "default_true")]
    pub forms_submit: bool,
}

impl Default for PublicApiPolicy {
    fn default() -> Self {
        Self {
            entries_read: true,
            media_read: true,
            theme_layout_read: true,
            schemas_read: true,
            seo_read: true,
            forms_submit: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub from_email: String,
    #[serde(default)]
    pub from_name: String,
    #[serde(default = "default_true")]
    pub use_tls: bool,
    #[serde(default)]
    pub notify_on_form_submit: bool,
    #[serde(default)]
    pub notify_to_email: String,
}

fn default_smtp_port() -> u16 {
    587
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 587,
            username: String::new(),
            password: String::new(),
            from_email: String::new(),
            from_name: "ZeeML CMS".to_string(),
            use_tls: true,
            notify_on_form_submit: false,
            notify_to_email: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: u64,
    pub actor: String,
    pub role: String,
    pub action: String,
    pub target: String,
    pub details: String,
    pub created_at_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferToken {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// "pull" | "push" | "full"
    pub scope: String,
    pub token_prefix: String,
    pub token_hash: String,
    pub created_at_epoch_sec: u64,
    pub expires_at_epoch_sec: Option<u64>,
    pub last_used_at_epoch_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTokenView {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scope: String,
    pub token_prefix: String,
    pub created_at_epoch_sec: u64,
    pub expires_at_epoch_sec: Option<u64>,
    pub last_used_at_epoch_sec: Option<u64>,
}

impl From<&TransferToken> for TransferTokenView {
    fn from(t: &TransferToken) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            description: t.description.clone(),
            scope: t.scope.clone(),
            token_prefix: t.token_prefix.clone(),
            created_at_epoch_sec: t.created_at_epoch_sec,
            expires_at_epoch_sec: t.expires_at_epoch_sec,
            last_used_at_epoch_sec: t.last_used_at_epoch_sec,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminBranding {
    #[serde(default = "default_brand_title")]
    pub app_title: String,
    #[serde(default)]
    pub menu_logo_url: Option<String>,
    #[serde(default)]
    pub auth_logo_url: Option<String>,
}

fn default_brand_title() -> String {
    "ZeeML CMS".to_string()
}

impl Default for AdminBranding {
    fn default() -> Self {
        Self {
            app_title: default_brand_title(),
            menu_logo_url: None,
            auth_logo_url: None,
        }
    }
}

pub struct CmsStorage {
    cms_db: Database,
    crawl_db: Database,
    media_dir: PathBuf,
}

use crate::http_client::now_epoch_sec;

fn prune_crawl_events_table(
    table: &mut redb::Table<'_, u64, &str>,
    max_retained: usize,
) -> Result<(), String> {
    let total = table.len().map_err(|e| e.to_string())? as usize;
    if total > max_retained {
        let excess = total - max_retained;
        let mut old_keys = Vec::with_capacity(excess);
        for item in table.iter().map_err(|e| e.to_string())?.take(excess) {
            let (k, _) = item.map_err(|e| e.to_string())?;
            old_keys.push(k.value());
        }
        for k in old_keys {
            let _ = table.remove(k);
        }
    }
    Ok(())
}

impl CmsStorage {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let media_dir = data_dir.join("media");
        fs::create_dir_all(&media_dir).map_err(|e| format!("Failed creating data/media dir: {e}"))?;
        let cms_path = data_dir.join("cms.redb");
        let crawl_path = data_dir.join("cms_crawl.redb");

        let cms_db = Database::create(&cms_path)
            .map_err(|e| format!("Failed opening {}: {e}", cms_path.display()))?;
        let crawl_db = Database::create(&crawl_path)
            .map_err(|e| format!("Failed opening {}: {e}", crawl_path.display()))?;

        let storage = Self {
            cms_db,
            crawl_db,
            media_dir,
        };
        storage.ensure_tables_and_seed()?;
        Ok(storage)
    }

    fn ensure_tables_and_seed(&self) -> Result<(), String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut entries = w.open_table(ENTRIES_TABLE).map_err(|e| e.to_string())?;
            if entries.get("/").map_err(|e| e.to_string())?.is_none() {
                let starter = ContentEntry {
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
                        extra_json_ld: None,
                    },
                    author: None,
                    tags: vec![],
                    excerpt: None,
                    locale: "en".to_string(),
                    translation_group: None,
                    publish_at: None,
                    unpublish_at: None,
                    review_stage: Some("published".to_string()),
                    review_note: None,
                    custom_fields: Default::default(),
                    template_id: None,
                    layout_overrides: None,
                    blocks: vec![
                        Block::Hero {
                            heading: "Welcome to ZeeML CMS".to_string(),
                            subheading: "Dual-mode SSR and headless publishing powered by a single lightweight Rust binary.".to_string(),
                            cta_label: Some("Open Admin Studio".to_string()),
                            cta_href: Some("/admin".to_string()),
                            align: None,
                            image_src: None,
                            image_alt: None,
                        },
                        Block::RichText {
                            heading: Some("Built for Speed and Search Clarity".to_string()),
                            heading_level: 2,
                            paragraphs: vec![
                                "Publish clean semantic HTML, Markdown twins, and JSON-LD graphs from one portable database with zero runtime bloat.".to_string(),
                            ],
                        },
                    ],
                    published_at: "2026-12-25T12:00:00Z".to_string(),
                    updated_at: "2026-12-25T12:00:00Z".to_string(),
                };
                let serialized = serde_json::to_string(&starter).map_err(|e| e.to_string())?;
                entries
                    .insert("/", serialized.as_str())
                    .map_err(|e| e.to_string())?;
            }
            let _ = w.open_table(REVISIONS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(REDIRECTS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(CUSTOM_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(PAGE_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(WEBHOOKS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(WEBHOOK_DELIVERIES_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(FORMS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(API_TOKENS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(SCHEMAS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(COMPONENTS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(AUDIT_LOGS_TABLE).map_err(|e| e.to_string())?;
            let _ = w.open_table(TRANSFER_TOKENS_TABLE).map_err(|e| e.to_string())?;

            let mut settings = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            if settings.get("theme").map_err(|e| e.to_string())?.is_none() {
                let theme_json =
                    serde_json::to_string(&ThemeTokens::default()).map_err(|e| e.to_string())?;
                settings
                    .insert("theme", theme_json.as_str())
                    .map_err(|e| e.to_string())?;
            }
            if settings.get("site_layout").map_err(|e| e.to_string())?.is_none() {
                let layout_json =
                    serde_json::to_string(&SiteLayout::default()).map_err(|e| e.to_string())?;
                settings
                    .insert("site_layout", layout_json.as_str())
                    .map_err(|e| e.to_string())?;
            }
        }
        w.commit().map_err(|e| e.to_string())?;

        let cw = self.crawl_db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = cw.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
            let _ = cw.open_table(CRAWL_META_TABLE).map_err(|e| e.to_string())?;
        }
        cw.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_theme(&self) -> Result<ThemeTokens, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("theme").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(ThemeTokens::default())
        }
    }

    pub fn set_theme(&self, theme: &ThemeTokens) -> Result<(), String> {
        let serialized = serde_json::to_string(theme).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("theme", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_custom_theme_shell(&self) -> Result<CustomThemeShell, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("custom_theme_shell").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(CustomThemeShell::default())
        }
    }

    pub fn set_custom_theme_shell(&self, shell: &CustomThemeShell) -> Result<(), String> {
        zeeml_cms_core::validate_custom_shell_html(&shell.custom_header_html)?;
        zeeml_cms_core::validate_custom_shell_html(&shell.custom_footer_html)?;
        let serialized = serde_json::to_string(shell).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("custom_theme_shell", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Upgrade Settings & Schema Version ----

    pub fn get_db_schema_version(&self) -> Result<u32, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("db_schema_version").map_err(|e| e.to_string())? {
            Ok(val.value().trim().parse::<u32>().unwrap_or(crate::updater::CURRENT_DB_SCHEMA_VERSION))
        } else {
            Ok(crate::updater::CURRENT_DB_SCHEMA_VERSION)
        }
    }

    pub fn set_db_schema_version(&self, ver: u32) -> Result<(), String> {
        let s = ver.to_string();
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("db_schema_version", s.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_upgrade_settings(&self) -> Result<crate::updater::UpgradeSettings, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("upgrade_settings").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(crate::updater::UpgradeSettings::default())
        }
    }

    pub fn set_upgrade_settings(&self, cfg: &crate::updater::UpgradeSettings) -> Result<(), String> {
        let serialized = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("upgrade_settings", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_site_layout(&self) -> Result<SiteLayout, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("site_layout").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(SiteLayout::default())
        }
    }

    pub fn set_site_layout(&self, layout: &SiteLayout) -> Result<(), String> {
        let serialized = serde_json::to_string(layout).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("site_layout", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_integrations(&self) -> Result<SiteIntegrations, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("integrations").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(SiteIntegrations::default())
        }
    }

    pub fn set_integrations(&self, cfg: &SiteIntegrations) -> Result<(), String> {
        let serialized = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("integrations", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_webhooks(&self) -> Result<Vec<WebhookSubscription>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(WEBHOOKS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            let hook: WebhookSubscription =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            out.push(hook);
        }
        Ok(out)
    }

    pub fn put_webhook(&self, hook: &WebhookSubscription) -> Result<(), String> {
        let url = hook.url.trim();
        let lower = url.to_ascii_lowercase();
        if (!lower.starts_with("https://") && !lower.starts_with("http://"))
            || !zeeml_cms_core::blocks::is_safe_url(url)
        {
            return Err("Webhook URL must be a valid http:// or https:// URL".to_string());
        }
        let host_port = url
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        let host_only = host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host_port)
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if host_only.is_empty() || host_only == "localhost" || host_only.ends_with(".local") {
            return Err("Webhook target cannot be localhost or .local (SSRF guard)".to_string());
        }
        if let Ok(ip) = host_only.parse::<IpAddr>() {
            if !is_ssrf_safe_ip(ip) {
                return Err("Webhook target IP is private/loopback/reserved (SSRF guard)".to_string());
            }
        }
        let serialized = serde_json::to_string(hook).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(WEBHOOKS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(hook.id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_webhook(&self, id: &str) -> Result<Option<WebhookSubscription>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(WEBHOOKS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get(id).map_err(|e| e.to_string())? {
            serde_json::from_str(val.value())
                .map(Some)
                .map_err(|e| e.to_string())
        } else {
            Ok(None)
        }
    }

    pub fn record_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<WebhookDelivery, String> {
        const MAX_DELIVERIES: usize = 200;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let mut saved = delivery.clone();
        {
            let mut table = w.open_table(WEBHOOK_DELIVERIES_TABLE).map_err(|e| e.to_string())?;
            let next_id = table
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            saved.id = next_id;
            let serialized = serde_json::to_string(&saved).map_err(|e| e.to_string())?;
            table
                .insert(next_id, serialized.as_str())
                .map_err(|e| e.to_string())?;
            let total = table.len().map_err(|e| e.to_string())? as usize;
            if total > MAX_DELIVERIES {
                let oldest = table
                    .iter()
                    .map_err(|e| e.to_string())?
                    .next()
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .map(|(k, _)| k.value());
                if let Some(old_k) = oldest {
                    let _ = table.remove(old_k);
                }
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(saved)
    }

    pub fn list_webhook_deliveries(&self, limit: usize) -> Result<Vec<WebhookDelivery>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(WEBHOOK_DELIVERIES_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(d) = serde_json::from_str::<WebhookDelivery>(val.value()) {
                out.push(d);
            }
        }
        out.reverse();
        out.truncate(limit);
        Ok(out)
    }

    // ---- Admin Authentication & Sessions (P0) ----

    pub fn has_admin_users(&self) -> Result<bool, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
        Ok(table.len().map_err(|e| e.to_string())? > 0)
    }

    pub fn create_first_admin(
        &self,
        name: &str,
        email: &str,
        password: &str,
    ) -> Result<AdminUser, String> {
        let clean_name = name.trim();
        let clean_email = email.trim().to_ascii_lowercase();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("Name must be 1 to 80 characters".to_string());
        }
        if clean_email.len() < 5 || !clean_email.contains('@') || !clean_email.contains('.') {
            return Err("Please enter a valid email address".to_string());
        }
        let password_hash = hash_password(password)?;
        let user = AdminUser {
            id: format!("usr_{}", random_hex(8)?),
            email: clean_email.clone(),
            name: clean_name.to_string(),
            role: "super_admin".to_string(),
            password_hash,
            created_at_epoch_sec: now_epoch_sec(),
        };
        let serialized = serde_json::to_string(&user).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            if table.len().map_err(|e| e.to_string())? > 0 {
                return Err("An admin account already exists".to_string());
            }
            table
                .insert(clean_email.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(user)
    }

    pub fn authenticate_admin(
        &self,
        email: &str,
        password: &str,
    ) -> Result<Option<AdminUser>, String> {
        let clean_email = email.trim().to_ascii_lowercase();
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
        let Some(val) = table.get(clean_email.as_str()).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut user: AdminUser = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
        if verify_password(password, &user.password_hash) {
            // Transparently upgrade legacy PBKDF2 hashes to Argon2id on successful sign-in
            if crate::crypto::needs_password_rehash(&user.password_hash) {
                if let Ok(new_hash) = hash_password(password) {
                    user.password_hash = new_hash;
                    if let Ok(serialized) = serde_json::to_string(&user) {
                        if let Ok(w) = self.cms_db.begin_write() {
                            if let Ok(mut wt) = w.open_table(ADMIN_USERS_TABLE) {
                                let _ = wt.insert(clean_email.as_str(), serialized.as_str());
                            }
                            let _ = w.commit();
                        }
                    }
                }
            }
            Ok(Some(user))
        } else {
            Ok(None)
        }
    }

    pub fn create_session(
        &self,
        user: &AdminUser,
        ttl_secs: u64,
    ) -> Result<(String, AdminSession), String> {
        let raw_token = random_hex(32)?;
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = now_epoch_sec();
        let session = AdminSession {
            token_hash: token_hash.clone(),
            user_id: user.id.clone(),
            email: user.email.clone(),
            name: user.name.clone(),
            role: user.role.clone(),
            created_at_epoch_sec: now,
            expires_at_epoch_sec: now.saturating_add(ttl_secs),
        };
        let serialized = serde_json::to_string(&session).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(token_hash.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok((raw_token, session))
    }

    pub fn validate_session(&self, raw_token: &str) -> Result<Option<AdminSession>, String> {
        if raw_token.len() < 16 {
            return Ok(None);
        }
        let token_hash = sha256_hex(raw_token.as_bytes());
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
        let Some(val) = table.get(token_hash.as_str()).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let mut session: AdminSession = serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
        if session.expires_at_epoch_sec < now_epoch_sec() {
            drop(table);
            drop(r);
            let _ = self.delete_session(raw_token);
            return Ok(None);
        }
        let users_table = r.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
        let live_user = users_table
            .get(session.email.to_ascii_lowercase().as_str())
            .map_err(|e| e.to_string())?
            .and_then(|v| serde_json::from_str::<AdminUser>(v.value()).ok());
        drop(users_table);
        drop(table);
        drop(r);
        let Some(user) = live_user else {
            let _ = self.delete_session(raw_token);
            return Ok(None);
        };
        session.role = user.role;
        session.name = user.name;
        Ok(Some(session))
    }

    pub fn delete_session(&self, raw_token: &str) -> Result<bool, String> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            existed = table
                .remove(token_hash.as_str())
                .map_err(|e| e.to_string())?
                .is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn revoke_sessions_for_email(
        &self,
        email: &str,
        keep_token_hash: Option<&str>,
    ) -> Result<usize, String> {
        let clean_email = email.trim().to_ascii_lowercase();
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let removed;
        {
            let mut table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let to_remove: Vec<String> = table
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|item| item.ok())
                .filter_map(|(k, v)| {
                    let key = k.value().to_string();
                    if keep_token_hash == Some(key.as_str()) {
                        return None;
                    }
                    let sess = serde_json::from_str::<AdminSession>(v.value()).ok()?;
                    if sess.email.eq_ignore_ascii_case(&clean_email) {
                        Some(key)
                    } else {
                        None
                    }
                })
                .collect();
            removed = to_remove.len();
            for key in to_remove {
                let _ = table.remove(key.as_str());
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    pub fn prune_expired_sessions(&self) -> Result<usize, String> {
        let now = now_epoch_sec();
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let removed;
        {
            let mut table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let expired: Vec<String> = table
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|item| item.ok())
                .filter_map(|(k, v)| {
                    let sess = serde_json::from_str::<AdminSession>(v.value()).ok()?;
                    if sess.expires_at_epoch_sec < now {
                        Some(k.value().to_string())
                    } else {
                        None
                    }
                })
                .collect();
            removed = expired.len();
            for key in expired {
                let _ = table.remove(key.as_str());
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(removed)
    }

    // ---- Multi-User RBAC Management (P1) ----

    pub fn list_admin_users(&self) -> Result<Vec<AdminUserPublic>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(u) = serde_json::from_str::<AdminUser>(val.value()) {
                out.push(AdminUserPublic::from(&u));
            }
        }
        out.sort_by(|a, b| a.created_at_epoch_sec.cmp(&b.created_at_epoch_sec));
        Ok(out)
    }

    pub fn create_admin_user(
        &self,
        name: &str,
        email: &str,
        password: &str,
        role: &str,
    ) -> Result<AdminUser, String> {
        let clean_name = name.trim();
        let clean_email = email.trim().to_ascii_lowercase();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("Name must be 1 to 80 characters".to_string());
        }
        if clean_email.len() < 5 || !clean_email.contains('@') || !clean_email.contains('.') {
            return Err("Please enter a valid email address".to_string());
        }
        if !matches!(role, "super_admin" | "editor" | "author") {
            return Err("Role must be 'super_admin', 'editor', or 'author'".to_string());
        }
        let password_hash = hash_password(password)?;
        let user = AdminUser {
            id: format!("usr_{}", random_hex(8)?),
            email: clean_email.clone(),
            name: clean_name.to_string(),
            role: role.to_string(),
            password_hash,
            created_at_epoch_sec: now_epoch_sec(),
        };
        let serialized = serde_json::to_string(&user).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            if table.get(clean_email.as_str()).map_err(|e| e.to_string())?.is_some() {
                return Err(format!("User with email '{clean_email}' already exists"));
            }
            table
                .insert(clean_email.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(user)
    }

    pub fn update_admin_role(&self, email: &str, new_role: &str) -> Result<AdminUserPublic, String> {
        if !matches!(new_role, "super_admin" | "editor" | "author") {
            return Err("Role must be 'super_admin', 'editor', or 'author'".to_string());
        }
        let clean_email = email.trim().to_ascii_lowercase();
        let all = self.list_admin_users()?;
        let super_count = all.iter().filter(|u| u.role == "super_admin").count();

        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let updated_pub;
        {
            let mut table = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            let existing = table
                .get(clean_email.as_str())
                .map_err(|e| e.to_string())?
                .map(|v| v.value().to_string());
            let Some(raw) = existing else {
                return Err("Admin user not found".to_string());
            };
            let mut user: AdminUser = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if user.role == "super_admin" && new_role != "super_admin" && super_count <= 1 {
                return Err("Cannot demote the last remaining Super Admin".to_string());
            }
            user.role = new_role.to_string();
            updated_pub = AdminUserPublic::from(&user);
            let serialized = serde_json::to_string(&user).map_err(|e| e.to_string())?;
            table
                .insert(clean_email.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
            let mut sess_table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
            let stale: Vec<String> = sess_table
                .iter()
                .map_err(|e| e.to_string())?
                .filter_map(|item| item.ok())
                .filter_map(|(k, v)| {
                    let s = serde_json::from_str::<AdminSession>(v.value()).ok()?;
                    if s.email.eq_ignore_ascii_case(&clean_email) {
                        Some(k.value().to_string())
                    } else {
                        None
                    }
                })
                .collect();
            for key in stale {
                let _ = sess_table.remove(key.as_str());
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(updated_pub)
    }

    pub fn delete_admin_user(&self, email: &str) -> Result<bool, String> {
        let clean_email = email.trim().to_ascii_lowercase();
        let all = self.list_admin_users()?;
        let super_count = all.iter().filter(|u| u.role == "super_admin").count();
        if let Some(target) = all.iter().find(|u| u.email == clean_email) {
            if target.role == "super_admin" && super_count <= 1 {
                return Err("Cannot delete the last remaining Super Admin".to_string());
            }
        }
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            existed = table
                .remove(clean_email.as_str())
                .map_err(|e| e.to_string())?
                .is_some();
            if existed {
                let mut sess_table = w.open_table(SESSIONS_TABLE).map_err(|e| e.to_string())?;
                let stale: Vec<String> = sess_table
                    .iter()
                    .map_err(|e| e.to_string())?
                    .filter_map(|item| item.ok())
                    .filter_map(|(k, v)| {
                        let s = serde_json::from_str::<AdminSession>(v.value()).ok()?;
                        if s.email.eq_ignore_ascii_case(&clean_email) {
                            Some(k.value().to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                for key in stale {
                    let _ = sess_table.remove(key.as_str());
                }
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn change_admin_password(
        &self,
        email: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), String> {
        let clean_email = email.trim().to_ascii_lowercase();
        let new_hash = hash_password(new_password)?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(ADMIN_USERS_TABLE).map_err(|e| e.to_string())?;
            let existing = table
                .get(clean_email.as_str())
                .map_err(|e| e.to_string())?
                .map(|v| v.value().to_string());
            let Some(raw) = existing else {
                return Err("User not found".to_string());
            };
            let mut user: AdminUser = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if !verify_password(current_password, &user.password_hash) {
                return Err("Current password is incorrect".to_string());
            }
            user.password_hash = new_hash;
            let serialized = serde_json::to_string(&user).map_err(|e| e.to_string())?;
            table
                .insert(clean_email.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Custom Content-Type Schemas (P1) ----

    pub fn list_schemas(&self) -> Result<Vec<ContentTypeSchema>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SCHEMAS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(sc) = serde_json::from_str::<ContentTypeSchema>(val.value()) {
                out.push(sc);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn get_schema(&self, id: &str) -> Result<Option<ContentTypeSchema>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SCHEMAS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get(id).map_err(|e| e.to_string())? {
            serde_json::from_str(val.value())
                .map(Some)
                .map_err(|e| e.to_string())
        } else {
            Ok(None)
        }
    }

    pub fn put_schema(&self, schema: &ContentTypeSchema) -> Result<(), String> {
        if let Err(errs) = validate_schema(schema) {
            return Err(errs.join("; "));
        }
        let serialized = serde_json::to_string(schema).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SCHEMAS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(schema.id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_schema(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(SCHEMAS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    // ---- Reusable Components (P3) ----

    pub fn list_components(&self) -> Result<Vec<ComponentSchema>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(COMPONENTS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(c) = serde_json::from_str::<ComponentSchema>(val.value()) {
                out.push(c);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn put_component(&self, comp: &ComponentSchema) -> Result<(), String> {
        if let Err(errs) = validate_component_schema(comp) {
            return Err(errs.join("; "));
        }
        let serialized = serde_json::to_string(comp).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(COMPONENTS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(comp.id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Audit Logs (P4) ----

    pub fn record_audit_log(
        &self,
        actor: &str,
        role: &str,
        action: &str,
        target: &str,
        details: &str,
    ) -> Result<AuditLogEntry, String> {
        const MAX_AUDIT_LOGS: usize = 2_000;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let entry;
        {
            let mut table = w.open_table(AUDIT_LOGS_TABLE).map_err(|e| e.to_string())?;
            let next_id = table
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            entry = AuditLogEntry {
                id: next_id,
                actor: actor.chars().take(120).collect(),
                role: role.chars().take(40).collect(),
                action: action.chars().take(64).collect(),
                target: target.chars().take(180).collect(),
                details: details.chars().take(300).collect(),
                created_at_epoch_sec: now_epoch_sec(),
            };
            let serialized = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
            table
                .insert(next_id, serialized.as_str())
                .map_err(|e| e.to_string())?;
            let total = table.len().map_err(|e| e.to_string())? as usize;
            if total > MAX_AUDIT_LOGS {
                let oldest = table
                    .iter()
                    .map_err(|e| e.to_string())?
                    .next()
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .map(|(k, _)| k.value());
                if let Some(old_k) = oldest {
                    let _ = table.remove(old_k);
                }
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(entry)
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogEntry>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(AUDIT_LOGS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(a) = serde_json::from_str::<AuditLogEntry>(val.value()) {
                out.push(a);
            }
        }
        out.reverse();
        out.truncate(limit);
        Ok(out)
    }

    pub fn count_audit_logs(&self) -> Result<u64, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(AUDIT_LOGS_TABLE).map_err(|e| e.to_string())?;
        table.len().map_err(|e| e.to_string())
    }

    // ---- Transfer Tokens (P4 Cross-Environment Sync) ----

    pub fn create_transfer_token(
        &self,
        name: &str,
        description: &str,
        scope: &str,
        ttl_days: Option<u64>,
    ) -> Result<(TransferTokenView, String), String> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("Transfer token name must be 1 to 80 characters".to_string());
        }
        if !matches!(scope, "pull" | "push" | "full") {
            return Err("Transfer token scope must be 'pull', 'push', or 'full'".to_string());
        }
        let raw_secret = format!("ztr_{}", random_hex(24)?);
        let token_prefix: String = raw_secret.chars().take(12).collect();
        let token_hash = sha256_hex(raw_secret.as_bytes());
        let now = now_epoch_sec();
        let expires_at_epoch_sec = ttl_days
            .filter(|&d| d > 0)
            .map(|d| now.saturating_add(d.saturating_mul(86_400)));
        let token = TransferToken {
            id: format!("tr_{}", random_hex(8)?),
            name: clean_name.to_string(),
            description: description.trim().chars().take(200).collect(),
            scope: scope.to_string(),
            token_prefix,
            token_hash,
            created_at_epoch_sec: now,
            expires_at_epoch_sec,
            last_used_at_epoch_sec: None,
        };
        let view = TransferTokenView::from(&token);
        let serialized = serde_json::to_string(&token).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(TRANSFER_TOKENS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(token.id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok((view, raw_secret))
    }

    pub fn list_transfer_tokens(&self) -> Result<Vec<TransferTokenView>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(TRANSFER_TOKENS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(t) = serde_json::from_str::<TransferToken>(val.value()) {
                out.push(TransferTokenView::from(&t));
            }
        }
        out.sort_by(|a, b| b.created_at_epoch_sec.cmp(&a.created_at_epoch_sec));
        Ok(out)
    }

    pub fn delete_transfer_token(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(TRANSFER_TOKENS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn verify_transfer_token(&self, raw_token: &str) -> Result<Option<TransferToken>, String> {
        if !raw_token.starts_with("ztr_") || raw_token.len() < 20 {
            return Ok(None);
        }
        let provided_hash = sha256_hex(raw_token.as_bytes());
        let now = now_epoch_sec();
        let mut matched: Option<TransferToken> = None;
        {
            let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
            let table = r.open_table(TRANSFER_TOKENS_TABLE).map_err(|e| e.to_string())?;
            for item in table.iter().map_err(|e| e.to_string())? {
                let (_, val) = item.map_err(|e| e.to_string())?;
                if let Ok(tok) = serde_json::from_str::<TransferToken>(val.value()) {
                    if constant_time_eq(tok.token_hash.as_bytes(), provided_hash.as_bytes()) {
                        if let Some(exp) = tok.expires_at_epoch_sec {
                            if exp < now {
                                return Ok(None);
                            }
                        }
                        matched = Some(tok);
                        break;
                    }
                }
            }
        }
        if let Some(mut tok) = matched {
            tok.last_used_at_epoch_sec = Some(now);
            if let Ok(serialized) = serde_json::to_string(&tok) {
                if let Ok(w) = self.cms_db.begin_write() {
                    if let Ok(mut table) = w.open_table(TRANSFER_TOKENS_TABLE) {
                        let _ = table.insert(tok.id.as_str(), serialized.as_str());
                    }
                    let _ = w.commit();
                }
            }
            return Ok(Some(tok));
        }
        Ok(None)
    }

    // ---- Admin White-Labeling (P4) ----

    pub fn get_admin_branding(&self) -> Result<AdminBranding, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("admin_branding").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(AdminBranding::default())
        }
    }

    pub fn set_admin_branding(&self, branding: &AdminBranding) -> Result<(), String> {
        if branding.app_title.trim().is_empty() || branding.app_title.len() > 60 {
            return Err("App title must be 1 to 60 characters".to_string());
        }
        for url_opt in [&branding.menu_logo_url, &branding.auth_logo_url] {
            if let Some(u) = url_opt {
                if !u.trim().is_empty() && !zeeml_cms_core::blocks::is_safe_url(u) {
                    return Err("Branding logo URL must be a safe relative or http(s) URL".to_string());
                }
            }
        }
        let serialized = serde_json::to_string(branding).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("admin_branding", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_component(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(COMPONENTS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    // ---- Public API Permissions & SMTP Config (P3) ----

    pub fn get_public_api_policy(&self) -> Result<PublicApiPolicy, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("public_api_policy").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(PublicApiPolicy::default())
        }
    }

    pub fn set_public_api_policy(&self, policy: &PublicApiPolicy) -> Result<(), String> {
        let serialized = serde_json::to_string(policy).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("public_api_policy", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_smtp_config(&self) -> Result<SmtpConfig, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get("smtp_config").map_err(|e| e.to_string())? {
            serde_json::from_str(val.value()).map_err(|e| e.to_string())
        } else {
            Ok(SmtpConfig::default())
        }
    }

    pub fn set_smtp_config(&self, cfg: &SmtpConfig) -> Result<(), String> {
        let mut to_save = cfg.clone();
        if to_save.password.is_empty() {
            if let Ok(prev) = self.get_smtp_config() {
                to_save.password = prev.password;
            }
        }
        let serialized = serde_json::to_string(&to_save).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(SETTINGS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert("smtp_config", serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Scoped & Expirable API Tokens (P0) ----

    pub fn create_api_token(
        &self,
        name: &str,
        description: &str,
        scope: &str,
        permissions: Vec<String>,
        ttl_days: Option<u64>,
    ) -> Result<(ApiTokenView, String), String> {
        let clean_name = name.trim();
        if clean_name.is_empty() || clean_name.len() > 80 {
            return Err("Token name must be 1 to 80 characters".to_string());
        }
        if !matches!(scope, "read_only" | "full_access" | "custom") {
            return Err("Token scope must be 'read_only', 'full_access', or 'custom'".to_string());
        }
        let clean_perms: Vec<String> = permissions
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if scope == "custom" && clean_perms.is_empty() {
            return Err("Custom scope requires at least one permission".to_string());
        }
        let raw_secret = format!("zcms_{}", random_hex(24)?);
        let token_prefix: String = raw_secret.chars().take(13).collect();
        let token_hash = sha256_hex(raw_secret.as_bytes());
        let now = now_epoch_sec();
        let expires_at_epoch_sec = ttl_days
            .filter(|&d| d > 0)
            .map(|d| now.saturating_add(d.saturating_mul(86_400)));

        let token = ApiToken {
            id: format!("tok_{}", random_hex(8)?),
            name: clean_name.to_string(),
            description: description.trim().chars().take(200).collect(),
            scope: scope.to_string(),
            permissions: clean_perms,
            token_prefix,
            token_hash,
            created_at_epoch_sec: now,
            expires_at_epoch_sec,
            last_used_at_epoch_sec: None,
        };
        let view = ApiTokenView::from(&token);
        let serialized = serde_json::to_string(&token).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(API_TOKENS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(token.id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok((view, raw_secret))
    }

    pub fn list_api_tokens(&self) -> Result<Vec<ApiTokenView>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(API_TOKENS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(tok) = serde_json::from_str::<ApiToken>(val.value()) {
                out.push(ApiTokenView::from(&tok));
            }
        }
        out.sort_by(|a, b| b.created_at_epoch_sec.cmp(&a.created_at_epoch_sec));
        Ok(out)
    }

    pub fn delete_api_token(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(API_TOKENS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn verify_api_token(&self, raw_token: &str) -> Result<Option<ApiToken>, String> {
        if !raw_token.starts_with("zcms_") || raw_token.len() < 20 {
            return Ok(None);
        }
        let provided_hash = sha256_hex(raw_token.as_bytes());
        let now = now_epoch_sec();
        let mut matched: Option<ApiToken> = None;
        {
            let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
            let table = r.open_table(API_TOKENS_TABLE).map_err(|e| e.to_string())?;
            for item in table.iter().map_err(|e| e.to_string())? {
                let (_, val) = item.map_err(|e| e.to_string())?;
                if let Ok(tok) = serde_json::from_str::<ApiToken>(val.value()) {
                    if constant_time_eq(tok.token_hash.as_bytes(), provided_hash.as_bytes()) {
                        if let Some(exp) = tok.expires_at_epoch_sec {
                            if exp < now {
                                return Ok(None);
                            }
                        }
                        matched = Some(tok);
                        break;
                    }
                }
            }
        }
        if let Some(mut tok) = matched {
            tok.last_used_at_epoch_sec = Some(now);
            if let Ok(serialized) = serde_json::to_string(&tok) {
                if let Ok(w) = self.cms_db.begin_write() {
                    if let Ok(mut table) = w.open_table(API_TOKENS_TABLE) {
                        let _ = table.insert(tok.id.as_str(), serialized.as_str());
                    }
                    let _ = w.commit();
                }
            }
            return Ok(Some(tok));
        }
        Ok(None)
    }

    pub fn delete_webhook(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(WEBHOOKS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn save_form_submission(
        &self,
        form_name: &str,
        name: &str,
        email: &str,
        message: &str,
        source_slug: &str,
    ) -> Result<FormSubmission, String> {
        const MAX_FORMS_RETAINED: usize = 5_000;
        if name.trim().is_empty() || email.trim().is_empty() || !email.contains('@') {
            return Err("Valid name and email are required".to_string());
        }
        if message.trim().is_empty() || message.len() > 4000 {
            return Err("Message must be 1 to 4,000 characters".to_string());
        }
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let submission;
        {
            let mut table = w.open_table(FORMS_TABLE).map_err(|e| e.to_string())?;
            let next_id = table
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            submission = FormSubmission {
                id: next_id,
                form_name: form_name.trim().chars().take(64).collect(),
                name: name.trim().chars().take(120).collect(),
                email: email.trim().chars().take(160).collect(),
                message: message.trim().chars().take(4000).collect(),
                source_slug: source_slug.trim().chars().take(160).collect(),
                created_at_epoch_sec: now_epoch_sec(),
            };
            let serialized = serde_json::to_string(&submission).map_err(|e| e.to_string())?;
            table
                .insert(next_id, serialized.as_str())
                .map_err(|e| e.to_string())?;
            let total = table.len().map_err(|e| e.to_string())? as usize;
            if total > MAX_FORMS_RETAINED {
                let oldest = table
                    .iter()
                    .map_err(|e| e.to_string())?
                    .next()
                    .transpose()
                    .map_err(|e| e.to_string())?
                    .map(|(k, _)| k.value());
                if let Some(old_k) = oldest {
                    let _ = table.remove(old_k);
                }
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(submission)
    }

    pub fn list_form_submissions(&self, limit: usize) -> Result<Vec<FormSubmission>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(FORMS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(sub) = serde_json::from_str::<FormSubmission>(val.value()) {
                out.push(sub);
            }
        }
        out.reverse();
        out.truncate(limit);
        Ok(out)
    }

    pub fn delete_form_submission(&self, id: u64) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(FORMS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn list_custom_templates(&self) -> Result<Vec<StarterTemplate>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(CUSTOM_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(tpl) = serde_json::from_str::<StarterTemplate>(val.value()) {
                out.push(tpl);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn get_custom_template(&self, id: &str) -> Result<Option<StarterTemplate>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(CUSTOM_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get(id).map_err(|e| e.to_string())? {
            let tpl: StarterTemplate =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            Ok(Some(tpl))
        } else {
            Ok(None)
        }
    }

    pub fn put_custom_template(&self, tpl: &StarterTemplate) -> Result<(), String> {
        let id = tpl.id.trim();
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Template id must be 1-64 alphanumeric/hyphen/underscore chars".to_string());
        }
        if tpl.name.trim().is_empty() {
            return Err("Template name must not be empty".to_string());
        }
        if let Err(errs) = validate_entry(&tpl.sample_entry) {
            return Err(format!("Template entry invalid: {}", errs.join("; ")));
        }
        let serialized = serde_json::to_string(tpl).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(CUSTOM_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(id, serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_custom_template(&self, id: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(CUSTOM_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(id).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn list_page_templates(&self) -> Result<Vec<PageTemplate>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(PAGE_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(mut tpl) = serde_json::from_str::<PageTemplate>(val.value()) {
                tpl.is_builtin = false;
                out.push(tpl);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn put_page_template(&self, tpl: &PageTemplate) -> Result<(), String> {
        let id = tpl.id.trim();
        if is_builtin_page_template_id(id) {
            return Err(format!("Cannot overwrite built-in layout template '{id}'. Choose a custom ID."));
        }
        if let Err(errs) = validate_page_template(tpl) {
            return Err(errs.join("; "));
        }
        let mut clean = tpl.clone();
        clean.id = id.to_string();
        clean.is_builtin = false;
        let serialized = serde_json::to_string(&clean).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(PAGE_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(id, serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_page_template(&self, id: &str) -> Result<bool, String> {
        let clean = id.trim();
        if is_builtin_page_template_id(clean) {
            return Err(format!("Cannot delete built-in layout template '{clean}'."));
        }
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(PAGE_TEMPLATES_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(clean).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn get_entry_by_slug(&self, slug: &str) -> Result<Option<ContentEntry>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(ENTRIES_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get(slug).map_err(|e| e.to_string())? {
            let entry: ContentEntry =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    pub fn list_entries(&self) -> Result<Vec<ContentEntry>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(ENTRIES_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            let entry: ContentEntry =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            out.push(entry);
        }
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    pub fn put_entry(&self, entry: &ContentEntry) -> Result<u64, String> {
        let serialized = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let rev_id;
        {
            let mut entries = w.open_table(ENTRIES_TABLE).map_err(|e| e.to_string())?;
            entries
                .insert(entry.slug.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;

            let mut revs = w.open_table(REVISIONS_TABLE).map_err(|e| e.to_string())?;
            rev_id = revs
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            let rev = EntryRevision {
                rev_id,
                slug: entry.slug.clone(),
                saved_at_epoch_sec: now_epoch_sec(),
                entry: entry.clone(),
            };
            let rev_json = serde_json::to_string(&rev).map_err(|e| e.to_string())?;
            revs.insert(rev_id, rev_json.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(rev_id)
    }

    pub fn delete_entry(&self, slug: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut entries = w.open_table(ENTRIES_TABLE).map_err(|e| e.to_string())?;
            existed = entries
                .remove(slug)
                .map_err(|e| e.to_string())?
                .is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn list_revisions(&self, slug_filter: Option<&str>) -> Result<Vec<EntryRevision>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(REVISIONS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            let rev: EntryRevision =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            if slug_filter.is_none() || slug_filter == Some(rev.slug.as_str()) {
                out.push(rev);
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn restore_revision(&self, rev_id: u64) -> Result<Option<ContentEntry>, String> {
        let found = {
            let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
            let table = r.open_table(REVISIONS_TABLE).map_err(|e| e.to_string())?;
            if let Some(val) = table.get(rev_id).map_err(|e| e.to_string())? {
                let rev: EntryRevision =
                    serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
                Some(rev.entry)
            } else {
                None
            }
        };
        if let Some(entry) = found {
            self.put_entry(&entry)?;
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    pub fn list_redirects(&self) -> Result<Vec<RedirectRule>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(REDIRECTS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            let rule: RedirectRule =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            out.push(rule);
        }
        Ok(out)
    }

    pub fn get_redirect(&self, from_path: &str) -> Result<Option<RedirectRule>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(REDIRECTS_TABLE).map_err(|e| e.to_string())?;
        if let Some(val) = table.get(from_path).map_err(|e| e.to_string())? {
            let rule: RedirectRule =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            Ok(Some(rule))
        } else {
            Ok(None)
        }
    }

    pub fn put_redirect(&self, rule: &RedirectRule) -> Result<(), String> {
        if !rule.from_path.starts_with('/') || rule.from_path.starts_with("//") {
            return Err("from_path must start with single '/'".to_string());
        }
        if rule.from_path == "/admin"
            || rule.from_path.starts_with("/admin/")
            || rule.from_path.starts_with("/api/")
        {
            return Err("from_path cannot override reserved /admin or /api/ routes".to_string());
        }
        if !matches!(rule.status_code, 301 | 302 | 410) {
            return Err("status_code must be 301, 302, or 410".to_string());
        }
        if rule.status_code != 410 {
            if !zeeml_cms_core::blocks::is_safe_url(&rule.to_path) {
                return Err("to_path must be a safe relative or http(s) URL".to_string());
            }
            if rule.from_path == rule.to_path {
                return Err("Redirect loop detected: from_path equals to_path".to_string());
            }
            // Check existing redirect graph for cycles
            let existing = self.list_redirects().unwrap_or_default();
            let mut cur = rule.to_path.as_str();
            for _ in 0..8 {
                if let Some(next) = existing.iter().find(|r| r.from_path == cur && r.status_code != 410) {
                    if next.to_path == rule.from_path {
                        return Err("Redirect loop detected across existing rules".to_string());
                    }
                    cur = next.to_path.as_str();
                } else {
                    break;
                }
            }
        }
        let serialized = serde_json::to_string(rule).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(REDIRECTS_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(rule.from_path.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_redirect(&self, from_path: &str) -> Result<bool, String> {
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(REDIRECTS_TABLE).map_err(|e| e.to_string())?;
            existed = table.remove(from_path).map_err(|e| e.to_string())?.is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(existed)
    }

    pub fn save_media_in_folder(
        &self,
        filename: &str,
        mime: &str,
        alt: &str,
        caption: &str,
        folder: &str,
        bytes: &[u8],
    ) -> Result<MediaAsset, String> {
        if !is_allowed_media_mime(mime) {
            return Err("Allowed formats: PNG, JPEG, WebP, GIF, MP4, WebM, MP3, WAV, OGG, and PDF".to_string());
        }
        let max_len = max_bytes_for_mime(mime);
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(format!(
                "Media file must be between 1 byte and {} MB",
                max_len / (1024 * 1024)
            ));
        }
        if !verify_media_magic_bytes(mime, bytes) {
            return Err("File content does not match declared MIME type".to_string());
        }
        let ext = mime_to_ext(mime).ok_or_else(|| "Unsupported MIME".to_string())?;
        let media_kind = classify_media_kind(mime).to_string();
        let (width, height) = if media_kind == "image" {
            detect_image_dimensions(bytes)
                .filter(|(w, h)| *w > 0 && *h > 0)
                .ok_or_else(|| "Could not parse valid image dimensions from header".to_string())?
        } else {
            (0, 0)
        };
        let ts = now_epoch_sec();
        let raw_id = format!("m_{}_{}.{}", ts, bytes.len(), ext);
        let id = sanitize_media_id(&raw_id).ok_or_else(|| "Invalid media id".to_string())?;
        let file_path = self.media_dir.join(&id);
        fs::write(&file_path, bytes).map_err(|e| format!("Failed writing media file: {e}"))?;

        let asset = MediaAsset {
            id: id.clone(),
            filename: filename.trim().to_string(),
            mime: mime.trim().to_ascii_lowercase(),
            media_kind,
            width,
            height,
            alt: alt.trim().to_string(),
            caption: caption.trim().chars().take(300).collect(),
            folder: normalize_media_folder(folder),
            bytes_len: bytes.len(),
            url: format!("/media/{id}"),
            created_at_epoch_sec: ts,
        };
        let serialized = serde_json::to_string(&asset).map_err(|e| e.to_string())?;
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
            table
                .insert(id.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(asset)
    }

    pub fn update_media_meta(
        &self,
        id: &str,
        filename: Option<&str>,
        alt: Option<&str>,
        caption: Option<&str>,
        folder: Option<&str>,
    ) -> Result<Option<MediaAsset>, String> {
        let Some(clean) = sanitize_media_id(id) else {
            return Ok(None);
        };
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let updated;
        {
            let mut table = w.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
            let existing = table
                .get(clean.as_str())
                .map_err(|e| e.to_string())?
                .map(|v| v.value().to_string());
            let Some(raw) = existing else {
                return Ok(None);
            };
            let mut asset: MediaAsset = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if let Some(f) = filename.map(|s| s.trim()).filter(|s| !s.is_empty()) {
                asset.filename = f.chars().take(120).collect();
            }
            if let Some(a) = alt {
                asset.alt = a.trim().chars().take(240).collect();
            }
            if let Some(c) = caption {
                asset.caption = c.trim().chars().take(300).collect();
            }
            if let Some(fld) = folder {
                asset.folder = normalize_media_folder(fld);
            }
            let serialized = serde_json::to_string(&asset).map_err(|e| e.to_string())?;
            table
                .insert(clean.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
            updated = Some(asset);
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    /// Replaces the physical bytes of an existing media asset while keeping the exact same `/media/<id>` URL.
    pub fn replace_media_file(
        &self,
        id: &str,
        mime: &str,
        bytes: &[u8],
    ) -> Result<Option<MediaAsset>, String> {
        let Some(clean) = sanitize_media_id(id) else {
            return Ok(None);
        };
        if !is_allowed_media_mime(mime) {
            return Err("Allowed formats: PNG, JPEG, WebP, GIF, MP4, WebM, MP3, WAV, OGG, and PDF".to_string());
        }
        let max_len = max_bytes_for_mime(mime);
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(format!(
                "Media file must be between 1 byte and {} MB",
                max_len / (1024 * 1024)
            ));
        }
        if !verify_media_magic_bytes(mime, bytes) {
            return Err("File content does not match declared MIME type".to_string());
        }
        let media_kind = classify_media_kind(mime).to_string();
        let (width, height) = if media_kind == "image" {
            detect_image_dimensions(bytes)
                .filter(|(w, h)| *w > 0 && *h > 0)
                .ok_or_else(|| "Could not parse valid image dimensions from header".to_string())?
        } else {
            (0, 0)
        };

        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let updated;
        {
            let mut table = w.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
            let existing = table
                .get(clean.as_str())
                .map_err(|e| e.to_string())?
                .map(|v| v.value().to_string());
            let Some(raw) = existing else {
                return Ok(None);
            };
            let mut asset: MediaAsset = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let file_path = self.media_dir.join(&clean);
            fs::write(&file_path, bytes).map_err(|e| format!("Failed replacing media file: {e}"))?;
            asset.mime = mime.trim().to_ascii_lowercase();
            asset.width = width;
            asset.height = height;
            asset.bytes_len = bytes.len();
            let serialized = serde_json::to_string(&asset).map_err(|e| e.to_string())?;
            table
                .insert(clean.as_str(), serialized.as_str())
                .map_err(|e| e.to_string())?;
            updated = Some(asset);
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(updated)
    }

    pub fn list_media(&self) -> Result<Vec<MediaAsset>, String> {
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())? {
            let (_, val) = item.map_err(|e| e.to_string())?;
            let asset: MediaAsset =
                serde_json::from_str(val.value()).map_err(|e| e.to_string())?;
            out.push(asset);
        }
        out.sort_by(|a, b| b.created_at_epoch_sec.cmp(&a.created_at_epoch_sec));
        Ok(out)
    }

    #[cfg(test)]
    pub fn read_media_bytes(&self, id: &str) -> Result<Option<(MediaAsset, Vec<u8>)>, String> {
        let clean = match sanitize_media_id(id) {
            Some(c) => c,
            None => return Ok(None),
        };
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
        let asset: MediaAsset = match table.get(clean.as_str()).map_err(|e| e.to_string())? {
            Some(val) => serde_json::from_str(val.value()).map_err(|e| e.to_string())?,
            None => return Ok(None),
        };
        let file_path = self.media_dir.join(&clean);
        match fs::read(&file_path) {
            Ok(bytes) => Ok(Some((asset, bytes))),
            Err(_) => Ok(None),
        }
    }

    /// Opens a media file handle and returns `(asset, File, total_bytes)` for O(1) RAM streaming.
    pub fn open_media_file(&self, id: &str) -> Result<Option<(MediaAsset, fs::File, u64)>, String> {
        let clean = match sanitize_media_id(id) {
            Some(c) => c,
            None => return Ok(None),
        };
        let r = self.cms_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
        let asset: MediaAsset = match table.get(clean.as_str()).map_err(|e| e.to_string())? {
            Some(val) => serde_json::from_str(val.value()).map_err(|e| e.to_string())?,
            None => return Ok(None),
        };
        let file_path = self.media_dir.join(&clean);
        match fs::File::open(&file_path) {
            Ok(file) => {
                let len = file.metadata().map(|m| m.len()).unwrap_or(0);
                Ok(Some((asset, file, len)))
            }
            Err(_) => Ok(None),
        }
    }

    pub fn delete_media(&self, id: &str) -> Result<bool, String> {
        let clean = match sanitize_media_id(id) {
            Some(c) => c,
            None => return Ok(false),
        };
        let w = self.cms_db.begin_write().map_err(|e| e.to_string())?;
        let existed;
        {
            let mut table = w.open_table(MEDIA_TABLE).map_err(|e| e.to_string())?;
            existed = table
                .remove(clean.as_str())
                .map_err(|e| e.to_string())?
                .is_some();
        }
        w.commit().map_err(|e| e.to_string())?;
        if existed {
            let _ = fs::remove_file(self.media_dir.join(&clean));
        }
        Ok(existed)
    }

    pub fn record_crawl_event(&self, event: &CrawlEvent) -> Result<(), String> {
        const MAX_CRAWL_EVENTS_RETAINED: usize = 50_000;
        let serialized = serde_json::to_string(event).map_err(|e| e.to_string())?;
        let w = self.crawl_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
            let next_id = table
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            table
                .insert(next_id, serialized.as_str())
                .map_err(|e| e.to_string())?;
            prune_crawl_events_table(&mut table, MAX_CRAWL_EVENTS_RETAINED)?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn count_crawl_events(&self) -> Result<u64, String> {
        let r = self.crawl_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
        table.len().map_err(|e| e.to_string())
    }

    pub fn record_crawl_events_batch(&self, events: &[CrawlEvent]) -> Result<usize, String> {
        const MAX_CRAWL_EVENTS_RETAINED: usize = 50_000;
        if events.is_empty() {
            return Ok(0);
        }
        let w = self.crawl_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
            let mut next_id = table
                .iter()
                .map_err(|e| e.to_string())?
                .next_back()
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|(k, _)| k.value() + 1)
                .unwrap_or(1);
            for ev in events {
                let serialized = serde_json::to_string(ev).map_err(|e| e.to_string())?;
                table
                    .insert(next_id, serialized.as_str())
                    .map_err(|e| e.to_string())?;
                next_id += 1;
            }
            prune_crawl_events_table(&mut table, MAX_CRAWL_EVENTS_RETAINED)?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(events.len())
    }

    pub fn get_crawl_meta(&self, key: &str) -> Result<Option<String>, String> {
        let r = self.crawl_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(CRAWL_META_TABLE).map_err(|e| e.to_string())?;
        Ok(table
            .get(key)
            .map_err(|e| e.to_string())?
            .map(|v| v.value().to_string()))
    }

    pub fn set_crawl_meta(&self, key: &str, value: &str) -> Result<(), String> {
        let w = self.crawl_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(CRAWL_META_TABLE).map_err(|e| e.to_string())?;
            table.insert(key, value).map_err(|e| e.to_string())?;
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_crawl_events(&self, limit: usize) -> Result<Vec<CrawlEvent>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let r = self.crawl_db.begin_read().map_err(|e| e.to_string())?;
        let table = r.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| e.to_string())?.rev().take(limit) {
            let (_, val) = item.map_err(|e| e.to_string())?;
            if let Ok(ev) = serde_json::from_str::<CrawlEvent>(val.value()) {
                out.push(ev);
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn prune_crawl_events_older_than(&self, cutoff_epoch_sec: u64) -> Result<usize, String> {
        let mut keys_to_remove = Vec::new();
        {
            let r = self.crawl_db.begin_read().map_err(|e| e.to_string())?;
            let table = r.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
            for item in table.iter().map_err(|e| e.to_string())? {
                let (k, val) = item.map_err(|e| e.to_string())?;
                if let Ok(ev) = serde_json::from_str::<CrawlEvent>(val.value()) {
                    if ev.ts_epoch_sec < cutoff_epoch_sec {
                        keys_to_remove.push(k.value());
                    }
                }
            }
        }
        if keys_to_remove.is_empty() {
            return Ok(0);
        }
        let w = self.crawl_db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = w.open_table(CRAWL_EVENTS_TABLE).map_err(|e| e.to_string())?;
            for k in &keys_to_remove {
                let _ = table.remove(*k);
            }
        }
        w.commit().map_err(|e| e.to_string())?;
        Ok(keys_to_remove.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revisions_redirects_media_and_theme_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).expect("open temp store");

        // 1. Revisions create & restore
        let mut entry = store.get_entry_by_slug("/").unwrap().unwrap();
        let orig_title = entry.seo.title.clone();
        let rev1 = store.put_entry(&entry).unwrap();
        entry.seo.title = "Updated Title For Revision Test — ZeeML CMS".to_string();
        let rev2 = store.put_entry(&entry).unwrap();
        assert!(rev2 > rev1);
        let restored = store.restore_revision(rev1).unwrap().unwrap();
        assert_eq!(restored.seo.title, orig_title);

        // 2. Redirects validation & lookup
        store
            .put_redirect(&RedirectRule {
                from_path: "/old-page".to_string(),
                to_path: "/new-page".to_string(),
                status_code: 301,
            })
            .unwrap();
        assert_eq!(store.get_redirect("/old-page").unwrap().unwrap().status_code, 301);
        assert!(store
            .put_redirect(&RedirectRule {
                from_path: "/bad".to_string(),
                to_path: "javascript:alert(1)".to_string(),
                status_code: 301,
            })
            .is_err());

        // 3. Media upload, PNG dimension extraction & delete
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png.extend_from_slice(&800u32.to_be_bytes());
        png.extend_from_slice(&600u32.to_be_bytes());
        let asset = store
            .save_media_in_folder("hero.png", "image/png", "Hero", "", "/", &png)
            .unwrap();
        assert_eq!((asset.width, asset.height), (800, 600));
        assert!(store.read_media_bytes(&asset.id).unwrap().is_some());
        assert!(store.delete_media(&asset.id).unwrap());

        // 4. Theme update
        let mut theme = store.get_theme().unwrap();
        theme.accent = "#0f4c81".to_string();
        store.set_theme(&theme).unwrap();
        assert_eq!(store.get_theme().unwrap().accent, "#0f4c81");

        // 5. Custom template save, list, XSS-import rejection & delete
        let mut tpl = zeeml_cms_core::list_starter_templates().remove(0);
        tpl.id = "my-custom-tpl".to_string();
        tpl.name = "My Custom Template".to_string();
        store.put_custom_template(&tpl).unwrap();
        assert_eq!(store.list_custom_templates().unwrap().len(), 1);
        assert!(store.get_custom_template("my-custom-tpl").unwrap().is_some());

        let mut bad_tpl = tpl.clone();
        bad_tpl.id = "bad-xss-tpl".to_string();
        bad_tpl.sample_entry.blocks.push(Block::CtaBanner {
            heading: "Bad".to_string(),
            body: "XSS".to_string(),
            button_label: "Click".to_string(),
            button_href: "javascript:alert(1)".to_string(),
        });
        assert!(store.put_custom_template(&bad_tpl).is_err());
        assert!(store.delete_custom_template("my-custom-tpl").unwrap());

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn admin_auth_sessions_scoped_tokens_and_webhook_deliveries() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_p0_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).expect("open temp store");

        // 1. First-run admin creation, duplicate rejection, login & session roundtrip
        assert!(!store.has_admin_users().unwrap());
        assert!(store.create_first_admin("Admin", "admin@example.com", "weak").is_err());
        let admin = store
            .create_first_admin("Himanshu", "admin@example.com", "SecurePass123")
            .unwrap();
        assert!(store.has_admin_users().unwrap());
        assert!(store
            .create_first_admin("Other", "other@example.com", "SecurePass123")
            .is_err());
        assert!(store.authenticate_admin("admin@example.com", "WrongPass123").unwrap().is_none());
        let authed = store.authenticate_admin("ADMIN@example.com", "SecurePass123").unwrap().unwrap();
        assert_eq!(authed.id, admin.id);

        let (raw_sess, _) = store.create_session(&authed, 3600).unwrap();
        assert!(store.validate_session(&raw_sess).unwrap().is_some());
        assert!(store.delete_session(&raw_sess).unwrap());
        assert!(store.validate_session(&raw_sess).unwrap().is_none());

        // 2. Scoped API tokens: create, verify, list (no secret leaked), revoke
        let (view, plain) = store
            .create_api_token("Next.js Read", "Frontend SSR", "read_only", vec![], Some(30))
            .unwrap();
        assert!(plain.starts_with("zcms_"));
        assert!(view.expires_at_epoch_sec.is_some());
        let verified = store.verify_api_token(&plain).unwrap().unwrap();
        assert_eq!(verified.scope, "read_only");
        assert!(verified.last_used_at_epoch_sec.is_some());
        assert_eq!(store.list_api_tokens().unwrap().len(), 1);
        assert!(store.delete_api_token(&view.id).unwrap());
        assert!(store.verify_api_token(&plain).unwrap().is_none());

        // 3. Webhook delivery log persistence
        let dlv = WebhookDelivery {
            id: 0,
            webhook_id: "wh_1".to_string(),
            event: "webhook.test".to_string(),
            url: "https://example.com/hook".to_string(),
            status_code: 200,
            ok: true,
            latency_ms: 42,
            response_snippet: "ok".to_string(),
            error: None,
            created_at_epoch_sec: now_epoch_sec(),
        };
        let saved = store.record_webhook_delivery(&dlv).unwrap();
        assert_eq!(saved.id, 1);
        assert_eq!(store.list_webhook_deliveries(10).unwrap().len(), 1);

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn p1_rbac_users_schemas_and_media_folders_replace() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_p1_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).expect("open temp store");

        // 1. Multi-user RBAC & last super_admin protection
        let _admin = store
            .create_first_admin("Owner", "owner@example.com", "OwnerPass123")
            .unwrap();
        assert!(store.update_admin_role("owner@example.com", "editor").is_err());
        assert!(store.delete_admin_user("owner@example.com").is_err());

        let author = store
            .create_admin_user("Writer", "writer@example.com", "WriterPass123", "author")
            .unwrap();
        assert_eq!(author.role, "author");
        let promoted = store.update_admin_role("writer@example.com", "editor").unwrap();
        assert_eq!(promoted.role, "editor");
        store
            .change_admin_password("writer@example.com", "WriterPass123", "NewWriterPass456")
            .unwrap();
        assert!(store
            .authenticate_admin("writer@example.com", "NewWriterPass456")
            .unwrap()
            .is_some());
        assert!(store.delete_admin_user("writer@example.com").unwrap());

        // 2. Content-Type schema CRUD
        let schema = ContentTypeSchema {
            id: "authors".to_string(),
            display_name: "Authors".to_string(),
            description: "Editorial writers".to_string(),
            is_single_type: false,
            default_template_id: None,
            fields: vec![zeeml_cms_core::SchemaField {
                name: "bio".to_string(),
                label: "Bio".to_string(),
                field_type: zeeml_cms_core::FieldType::LongText,
                required: true,
                unique: false,
                private: false,
                min_len: Some(10),
                max_len: Some(500),
                enum_options: vec![],
                relation_collection: None,
                relation_many: false,
                component_id: None,
                allowed_components: vec![],
                condition: None,
            }],
        };
        store.put_schema(&schema).unwrap();
        assert_eq!(store.list_schemas().unwrap().len(), 1);
        assert!(store.get_schema("authors").unwrap().is_some());
        assert!(store.delete_schema("authors").unwrap());

        // 3. Media folder, metadata edit, and file replace preserving URL/ID
        let mut png1 = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png1.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png1.extend_from_slice(&640u32.to_be_bytes());
        png1.extend_from_slice(&480u32.to_be_bytes());
        let asset = store
            .save_media_in_folder("banner.png", "image/png", "Old Alt", "Old Cap", "/blog/2026", &png1)
            .unwrap();
        assert_eq!(asset.folder, "/blog/2026");

        let updated = store
            .update_media_meta(&asset.id, Some("hero-banner.png"), Some("New Alt"), Some("New Cap"), Some("/brand"))
            .unwrap()
            .unwrap();
        assert_eq!(updated.filename, "hero-banner.png");
        assert_eq!(updated.alt, "New Alt");
        assert_eq!(updated.caption, "New Cap");
        assert_eq!(updated.folder, "/brand");

        let mut png2 = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png2.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png2.extend_from_slice(&1200u32.to_be_bytes());
        png2.extend_from_slice(&630u32.to_be_bytes());
        let replaced = store
            .replace_media_file(&asset.id, "image/png", &png2)
            .unwrap()
            .unwrap();
        assert_eq!(replaced.id, asset.id);
        assert_eq!(replaced.url, asset.url);
        assert_eq!((replaced.width, replaced.height), (1200, 630));

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn p4_audit_logs_transfer_tokens_and_branding() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_p4_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).expect("open temp store");

        // 1. Audit log recording & listing
        let a = store
            .record_audit_log("owner@zeeml.test", "super_admin", "entry.save", "/about", "Published")
            .unwrap();
        assert_eq!(a.id, 1);
        assert_eq!(store.list_audit_logs(10).unwrap().len(), 1);

        // 2. Transfer tokens create, verify & revoke
        let (tv, plain) = store
            .create_transfer_token("Staging Pull", "Sync to staging", "pull", Some(7))
            .unwrap();
        assert!(plain.starts_with("ztr_"));
        let verified = store.verify_transfer_token(&plain).unwrap().unwrap();
        assert_eq!(verified.scope, "pull");
        assert!(store.delete_transfer_token(&tv.id).unwrap());
        assert!(store.verify_transfer_token(&plain).unwrap().is_none());

        // 3. White-label branding validation & roundtrip
        let b = AdminBranding {
            app_title: "Acme Editorial".to_string(),
            menu_logo_url: Some("/media/logo.png".to_string()),
            auth_logo_url: None,
        };
        store.set_admin_branding(&b).unwrap();
        assert_eq!(store.get_admin_branding().unwrap().app_title, "Acme Editorial");
        let bad = AdminBranding {
            app_title: "Bad".to_string(),
            menu_logo_url: Some("javascript:alert(1)".to_string()),
            auth_logo_url: None,
        };
        assert!(store.set_admin_branding(&bad).is_err());

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sessions_revoked_on_role_change_delete_and_password_change() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_sess_rev_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).expect("open temp store");

        let _owner = store
            .create_first_admin("Owner", "owner@zeeml.test", "OwnerPass123!")
            .unwrap();
        let editor = store
            .create_admin_user("Editor", "editor@zeeml.test", "EditorPass123!", "editor")
            .unwrap();

        let (tok1, _) = store.create_session(&editor, 3600).unwrap();
        let (tok2, _) = store.create_session(&editor, 3600).unwrap();
        assert!(store.validate_session(&tok1).unwrap().is_some());
        assert!(store.validate_session(&tok2).unwrap().is_some());

        // Password change revokes other sessions while keeping caller session
        let keep_hash = sha256_hex(tok1.as_bytes());
        store
            .change_admin_password("editor@zeeml.test", "EditorPass123!", "EditorNewPass456!")
            .unwrap();
        let revoked = store
            .revoke_sessions_for_email("editor@zeeml.test", Some(&keep_hash))
            .unwrap();
        assert_eq!(revoked, 1);
        assert!(store.validate_session(&tok1).unwrap().is_some());
        assert!(store.validate_session(&tok2).unwrap().is_none());

        // Role change atomically revokes remaining sessions
        store.update_admin_role("editor@zeeml.test", "author").unwrap();
        assert!(store.validate_session(&tok1).unwrap().is_none());

        // New session reflects live role and disappears on user delete
        let (tok3, _) = store.create_session(&editor, 3600).unwrap();
        assert_eq!(store.validate_session(&tok3).unwrap().unwrap().role, "author");
        assert!(store.delete_admin_user("editor@zeeml.test").unwrap());
        assert!(store.validate_session(&tok3).unwrap().is_none());

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }
}
