use std::net::IpAddr;
use std::path::PathBuf;

pub fn parse_trusted_proxies(raw: &str) -> Vec<IpAddr> {
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect()
}

#[derive(Debug, Clone)]
pub struct CmsConfig {
    pub host: String,
    pub port: u16,
    pub is_prod: bool,
    pub site_url: String,
    pub site_name: String,
    pub data_dir: PathBuf,
    pub admin_ui_dir: PathBuf,
    pub dev_ui_from_disk: bool,
    pub max_concurrent_conns: usize,
    pub socket_timeout_secs: u64,
    /// Explicit reverse-proxy IPs allowed to supply X-Real-IP / X-Forwarded-For.
    /// Empty by default (direct peer IP is always used unless explicitly opted in).
    pub trusted_proxies: Vec<IpAddr>,
    /// Optional Bearer API token required for write endpoints when set (mandatory in prod).
    pub api_token: Option<String>,
    /// Optional fail-open Content AI sidecar URL (e.g., M33 or Ollama). None by default.
    pub ai_sidecar_url: Option<String>,
    /// Optional Bearer API key sent to the AI sidecar. None by default.
    pub ai_api_key: Option<String>,
    /// Optional fail-open TTS sidecar URL (e.g., M42-Orion). None by default (Guardrail #8).
    pub tts_sidecar_url: Option<String>,
    /// Optional Bearer API key sent to the TTS sidecar. None by default.
    pub tts_api_key: Option<String>,
    /// Request timeout (seconds) for Writing Assistant sidecar calls.
    pub ai_timeout_secs: u64,
    /// Request timeout (seconds) for Audio Narration sidecar calls.
    pub tts_timeout_secs: u64,
    /// Maximum concurrent in-flight AI/TTS proxy requests.
    pub ai_max_concurrent: usize,
    /// Enable the built-in Streamable HTTP MCP endpoint (`POST /mcp`). Default: true.
    pub mcp_enabled: bool,
    /// Signed release manifest URL (defaults to https://releases.zeeml.com/cms/releases.json).
    pub update_manifest_url: String,
    /// Optional Ed25519 public key hex override for custom/staging release signing.
    pub update_pubkey_hex: Option<String>,
    /// Comma-separated local Nginx/Apache/Caddy access log file paths for the built-in log tailer.
    pub access_log_paths: Vec<PathBuf>,
    /// Poll interval (seconds) for the built-in local access log tailer (5..=300).
    pub access_log_poll_secs: u64,
    /// Enable daily background sync of official search/AI bot IP ranges.
    pub bot_ip_sync_enabled: bool,
}

impl CmsConfig {
    pub fn from_env() -> Self {
        let host = std::env::var("ZEEML_CMS_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port = std::env::var("ZEEML_CMS_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(5090);
        let site_url = std::env::var("ZEEML_CMS_SITE_URL")
            .unwrap_or_else(|_| format!("http://{host}:{port}"));
        let site_name =
            std::env::var("ZEEML_CMS_SITE_NAME").unwrap_or_else(|_| "ZeeML CMS".to_string());
        let data_dir = std::env::var("ZEEML_CMS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("data"));
        let admin_ui_dir = std::env::var("ZEEML_CMS_ADMIN_UI_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("admin_ui"));
        let dev_ui_from_disk = std::env::var("ZEEML_CMS_DEV_UI")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(cfg!(debug_assertions));
        let is_prod = std::env::var("ZEEML_CMS_ENV")
            .or_else(|_| std::env::var("NODE_ENV"))
            .map(|v| v.eq_ignore_ascii_case("production"))
            .unwrap_or(false);
        let max_concurrent_conns = std::env::var("ZEEML_CMS_MAX_CONNS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(64)
            .clamp(4, 1024);
        let socket_timeout_secs = std::env::var("ZEEML_CMS_SOCKET_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(5)
            .clamp(1, 60);
        let trusted_proxies = std::env::var("ZEEML_CMS_TRUSTED_PROXIES")
            .map(|v| parse_trusted_proxies(&v))
            .unwrap_or_default();
        let api_token = std::env::var("ZEEML_CMS_API_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let ai_sidecar_url = std::env::var("ZEEML_AI_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let ai_api_key = std::env::var("ZEEML_AI_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tts_sidecar_url = std::env::var("ZEEML_TTS_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tts_api_key = std::env::var("ZEEML_TTS_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let ai_timeout_secs = std::env::var("ZEEML_AI_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(45)
            .clamp(5, 120);
        let tts_timeout_secs = std::env::var("ZEEML_TTS_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(90)
            .clamp(10, 240);
        let ai_max_concurrent = std::env::var("ZEEML_AI_MAX_CONCURRENT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(2)
            .clamp(1, 8);
        let mcp_enabled = std::env::var("ZEEML_CMS_MCP_ENABLED")
            .ok()
            .map(|v| {
                let t = v.trim();
                !(t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off"))
            })
            .unwrap_or(true);
        let update_manifest_url = std::env::var("ZEEML_CMS_UPDATE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://releases.zeeml.com/cms/releases.json".to_string());
        let update_pubkey_hex = std::env::var("ZEEML_CMS_UPDATE_PUBKEY")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let access_log_paths = std::env::var("ZEEML_CMS_ACCESS_LOG")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let access_log_poll_secs = std::env::var("ZEEML_CMS_ACCESS_LOG_POLL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(15)
            .clamp(5, 300);
        let bot_ip_sync_enabled = std::env::var("ZEEML_CMS_BOT_IP_SYNC")
            .ok()
            .map(|v| {
                let t = v.trim();
                if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("off") {
                    false
                } else if t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("on") {
                    true
                } else {
                    is_prod
                }
            })
            .unwrap_or(is_prod);

        Self {
            host,
            port,
            is_prod,
            site_url,
            site_name,
            data_dir,
            admin_ui_dir,
            dev_ui_from_disk,
            max_concurrent_conns,
            socket_timeout_secs,
            trusted_proxies,
            api_token,
            ai_sidecar_url,
            ai_api_key,
            tts_sidecar_url,
            tts_api_key,
            ai_timeout_secs,
            tts_timeout_secs,
            ai_max_concurrent,
            mcp_enabled,
            update_manifest_url,
            update_pubkey_hex,
            access_log_paths,
            access_log_poll_secs,
            bot_ip_sync_enabled,
        }
    }
}
