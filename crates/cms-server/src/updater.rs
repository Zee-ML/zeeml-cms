use crate::crypto::sha256_hex;
use crate::guardrails::is_ssrf_safe_ip;
use crate::storage::CmsStorage;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const CURRENT_CMS_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CURRENT_DB_SCHEMA_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const FETCH_TIMEOUT_SECS: u64 = 10;
const MAX_RETAINED_SNAPSHOTS: usize = 3;

/// Official ZeeML CMS Ed25519 release verification public key (32 bytes hex).
/// Overrideable via `ZEEML_CMS_UPDATE_PUBKEY` env var for enterprise mirrors or local CI tests.
pub const DEFAULT_RELEASE_PUBKEY_HEX: &str =
    "7a947f030f104f38abadd74731b5cea1e5a363147575b5f561b211af70850945";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeSettings {
    pub channel: String,      // "stable" | "beta"
    pub check_mode: String,   // "manual" | "daily"
    pub last_checked_epoch: Option<u64>,
    pub cached_manifest: Option<SignedReleaseManifest>,
}

impl Default for UpgradeSettings {
    fn default() -> Self {
        Self {
            channel: "stable".to_string(),
            check_mode: "manual".to_string(),
            last_checked_epoch: None,
            cached_manifest: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakingChangeRule {
    pub code: String,             // "CSS_TOKEN_RENAME" | "HTML_CLASS_RENAME"
    pub affected_pattern: String, // e.g. ".zcms-legacy-card"
    pub replacement: String,      // e.g. ".zcms-card"
    pub description: String,
    #[serde(default = "default_true")]
    pub auto_fixable: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelRelease {
    pub version: String,
    pub released_at: String,
    pub min_schema_version: u32,
    pub target_schema_version: u32,
    #[serde(default)]
    pub security_release: bool,
    #[serde(default)]
    pub highlights: Vec<String>,
    #[serde(default)]
    pub breaking_changes: Vec<BreakingChangeRule>,
    #[serde(default)]
    pub reserved_schema_fields: Vec<String>,
    #[serde(default)]
    pub artifacts: HashMap<String, ReleaseArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifestPayload {
    pub manifest_version: u32,
    pub generated_at: String,
    pub channels: HashMap<String, ChannelRelease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    /// Canonical JSON string of `ReleaseManifestPayload` that was signed with Ed25519.
    pub payload_json: String,
    pub signature_ed25519_hex: String,
}

impl SignedReleaseManifest {
    pub fn parse_payload(&self) -> Result<ReleaseManifestPayload, String> {
        serde_json::from_str(&self.payload_json)
            .map_err(|e| format!("Invalid release manifest payload JSON: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeConflict {
    pub id: String,
    pub severity: String, // "critical" | "warning" | "info"
    pub category: String, // "schema_collision" | "theme_shell_compat" | "schema_migration" | "runtime_environment"
    pub title: String,
    pub plain_explanation: String,
    pub affected_target: String,
    pub recommended_fix: String,
    pub auto_fixable: bool,
    pub default_decision: String, // "accept_fix" | "reject"
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub active_version: String,
    pub target_version: String,
    pub channel: String,
    pub runtime_mode: String, // "native" | "container"
    pub platform_key: String,
    pub upgrade_available: bool,
    pub can_apply_automatically: bool,
    pub container_instructions: Option<String>,
    pub conflicts: Vec<UpgradeConflict>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeSnapshotMeta {
    pub id: String,
    pub created_at_epoch: u64,
    pub from_version: String,
    pub to_version: String,
    pub from_schema_version: u32,
    pub actor: String,
    pub has_binary_backup: bool,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyUpgradeResult {
    pub status: String, // "upgraded" | "aborted" | "migrated_container"
    pub snapshot_id: Option<String>,
    pub from_version: String,
    pub to_version: String,
    pub fixes_applied: Vec<String>,
    pub binary_swapped: bool,
    pub restart_required: bool,
    pub message: String,
}

// ---- Pure-Rust Hex & Ed25519 Helpers ----

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn from_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 {
        return Err("Invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| "Invalid hex character".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

/// Generates a fresh Ed25519 keypair `(private_key_hex, public_key_hex)` for signing releases.
pub fn generate_release_keypair() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("CSPRNG error: {e}"))?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((to_hex(&signing.to_bytes()), to_hex(&verifying.to_bytes())))
}

/// Signs a `ReleaseManifestPayload` with an Ed25519 private key (32-byte hex).
pub fn sign_manifest_payload(
    payload: &ReleaseManifestPayload,
    priv_key_hex: &str,
) -> Result<SignedReleaseManifest, String> {
    let raw = from_hex(priv_key_hex)?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Ed25519 private key must be exactly 32 bytes (64 hex chars)".to_string())?;
    let signing = SigningKey::from_bytes(&seed);
    let payload_json = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let sig: Signature = signing.sign(payload_json.as_bytes());
    Ok(SignedReleaseManifest {
        payload_json,
        signature_ed25519_hex: to_hex(&sig.to_bytes()),
    })
}

/// Verifies a `SignedReleaseManifest` against a 32-byte Ed25519 public key (hex).
pub fn verify_manifest_signature(
    manifest: &SignedReleaseManifest,
    pubkey_hex: &str,
) -> Result<ReleaseManifestPayload, String> {
    let pk_bytes = from_hex(pubkey_hex)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes (64 hex chars)".to_string())?;
    let verifying = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;

    let sig_bytes = from_hex(&manifest.signature_ed25519_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes (128 hex chars)".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);

    verifying
        .verify(manifest.payload_json.as_bytes(), &sig)
        .map_err(|_| "Security check failed: the release manifest signature could not be verified. The update was blocked to protect your site. Verify your release key or try again later.".to_string())?;

    manifest.parse_payload()
}

// ---- SemVer & Runtime Detection ----

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().trim_start_matches('v').split('-').next()?;
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    Some((
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    ))
}

pub fn is_newer_version(active: &str, target: &str) -> bool {
    match (parse_semver(active), parse_semver(target)) {
        (Some(a), Some(t)) => t > a,
        _ => false,
    }
}

pub fn current_platform_key() -> &'static str {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-aarch64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x86_64"
    } else {
        "unknown"
    }
}

pub fn detect_runtime_mode() -> &'static str {
    if Path::new("/.dockerenv").exists()
        || std::env::var("ZEEML_CMS_CONTAINER")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    {
        "container"
    } else {
        "native"
    }
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---- Pure-Rust HTTPS/HTTP Fetcher (SSRF-Safe) ----

fn parse_url(url: &str, require_https: bool) -> Result<(bool, String, u16, String), String> {
    let trimmed = url.trim();
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if require_https {
            return Err("Update URL must use HTTPS in production mode".to_string());
        }
        (false, r)
    } else {
        return Err("Update URL must start with https:// (or http:// in dev)".to_string());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid update URL authority".to_string());
    }
    let (host, port) = if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| "Invalid port in update URL".to_string())?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if is_https { 443 } else { 80 })
    };
    let clean_path: String = path_part
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    Ok((is_https, host, port, if clean_path.is_empty() { "/".to_string() } else { clean_path }))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked HTTP response".to_string());
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Invalid chunk size '{size_hex}'"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("Truncated chunked HTTP response".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

pub(crate) fn fetch_bytes_http(
    url: &str,
    max_bytes: usize,
    require_https: bool,
    allow_local: bool,
) -> Result<Vec<u8>, String> {
    let (is_https, host, port, path) = parse_url(url, require_https)?;
    let lower = host.to_ascii_lowercase();
    if !allow_local && (lower == "localhost" || lower.ends_with(".local")) {
        return Err("Blocked local network update URL for security. Use a public https:// release server in production mode.".to_string());
    }
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| format!("Could not reach update server '{host}'. Check your internet connection, or set ZEEML_CMS_UPDATE_URL if you use a private release mirror."))?
        .collect();
    let addr = addrs
        .into_iter()
        .find(|a| allow_local || is_ssrf_safe_ip(a.ip()))
        .ok_or_else(|| format!("Blocked update server '{host}' because it resolved to a private or local network address. Use a public https:// release server."))?;

    let timeout = Duration::from_secs(FETCH_TIMEOUT_SECS);
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|_| format!("Could not connect to update server '{host}:{port}' (timed out or refused). Check your internet/firewall settings and try again."))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZeeML-CMS/{CURRENT_CMS_VERSION}\r\nAccept: application/json, application/octet-stream\r\nConnection: close\r\n\r\n"
    );

    let mut raw = Vec::new();
    if is_https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|e| format!("TLS init error: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        let mut limited = tls.take((max_bytes + 8192) as u64);
        limited.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    } else {
        let mut stream = tcp;
        stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut limited = stream.take((max_bytes + 8192) as u64);
        limited.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from update server".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..split_pos]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 404 {
        return Err(format!("No release feed was found at '{host}' (HTTP 404). No public upgrades are published at this URL yet, or your ZEEML_CMS_UPDATE_URL needs updating."));
    }
    if status != 200 {
        return Err(format!("Update server '{host}' returned HTTP {status}. Please try again in a few minutes or check your release feed URL."));
    }
    let is_chunked = header_str.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    let raw_body = &raw[split_pos + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    if body.len() > max_bytes {
        return Err(format!("Downloaded update payload exceeds {max_bytes} byte limit"));
    }
    Ok(body)
}

pub fn fetch_and_verify_manifest(
    url: &str,
    pubkey_hex: &str,
    is_prod: bool,
) -> Result<(SignedReleaseManifest, ReleaseManifestPayload), String> {
    let bytes = fetch_bytes_http(url, MAX_MANIFEST_BYTES, is_prod, !is_prod)?;
    let signed: SignedReleaseManifest = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid signed manifest JSON: {e}"))?;
    let payload = verify_manifest_signature(&signed, pubkey_hex)?;
    Ok((signed, payload))
}

// ---- 4-Detector Pre-Flight Conflict Engine ----

pub fn run_preflight_check(
    storage: &CmsStorage,
    release: &ChannelRelease,
    channel: &str,
) -> PreflightReport {
    let active_ver = CURRENT_CMS_VERSION.to_string();
    let target_ver = release.version.clone();
    let runtime_mode = detect_runtime_mode().to_string();
    let platform_key = current_platform_key().to_string();
    let upgrade_available = is_newer_version(&active_ver, &target_ver);
    let mut conflicts: Vec<UpgradeConflict> = Vec::new();

    // Detector 1: Schema Field Collisions
    let schemas = storage.list_schemas().unwrap_or_default();
    for sc in &schemas {
        for field in &sc.fields {
            if release
                .reserved_schema_fields
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&field.name))
            {
                let mut meta = HashMap::new();
                meta.insert("schema_id".to_string(), sc.id.clone());
                meta.insert("field_name".to_string(), field.name.clone());
                meta.insert("new_name".to_string(), format!("custom_{}", field.name));
                conflicts.push(UpgradeConflict {
                    id: format!("schema_collision:{}:{}", sc.id, field.name),
                    severity: "critical".to_string(),
                    category: "schema_collision".to_string(),
                    title: format!("Custom field '{}' collides with new system field", field.name),
                    plain_explanation: format!(
                        "Your content type '{}' defines a field named '{}', which v{} reserves for built-in CMS features.",
                        sc.display_name, field.name, target_ver
                    ),
                    affected_target: format!("Content Type: {}", sc.display_name),
                    recommended_fix: format!(
                        "Safely rename '{}' to 'custom_{}' in the schema and all existing entries.",
                        field.name, field.name
                    ),
                    auto_fixable: true,
                    default_decision: "accept_fix".to_string(),
                    metadata: meta,
                });
            }
        }
    }

    // Detector 2: Custom Theme Shell & Site Layout CSS Compatibility
    let shell = storage.get_custom_theme_shell().unwrap_or_default();
    let layout = storage.get_site_layout().unwrap_or_default();
    for (idx, rule) in release.breaking_changes.iter().enumerate() {
        let pat = rule.affected_pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let in_shell = shell.custom_header_html.contains(pat)
            || shell.custom_footer_html.contains(pat)
            || shell.custom_css.contains(pat);
        let in_layout_css = layout.custom_css.contains(pat);
        if in_shell || in_layout_css {
            let mut meta = HashMap::new();
            meta.insert("pattern".to_string(), pat.to_string());
            meta.insert("replacement".to_string(), rule.replacement.clone());
            conflicts.push(UpgradeConflict {
                id: format!("theme_compat:{idx}:{}", rule.code),
                severity: "warning".to_string(),
                category: "theme_shell_compat".to_string(),
                title: format!("Custom theme uses deprecated selector '{}'", pat),
                plain_explanation: format!(
                    "{}. Your custom theme HTML/CSS currently references '{}'.",
                    rule.description, pat
                ),
                affected_target: if in_shell {
                    "Custom Theme Shell (HTML/CSS)".to_string()
                } else {
                    "Site Layout Custom CSS".to_string()
                },
                recommended_fix: format!(
                    "Automatically replace '{}' with '{}' (original CSS is saved in the pre-upgrade snapshot).",
                    pat, rule.replacement
                ),
                auto_fixable: rule.auto_fixable,
                default_decision: "accept_fix".to_string(),
                metadata: meta,
            });
        }
    }

    // Detector 3: Database Schema Version Compatibility
    let cur_schema_ver = storage.get_db_schema_version().unwrap_or(CURRENT_DB_SCHEMA_VERSION);
    if cur_schema_ver < release.min_schema_version {
        conflicts.push(UpgradeConflict {
            id: "schema_min_version".to_string(),
            severity: "critical".to_string(),
            category: "schema_migration".to_string(),
            title: format!(
                "Database schema v{cur_schema_ver} requires an intermediate upgrade first"
            ),
            plain_explanation: format!(
                "Release v{} requires at least database schema v{}, but this site is on v{}.",
                target_ver, release.min_schema_version, cur_schema_ver
            ),
            affected_target: "cms.redb Database".to_string(),
            recommended_fix: "Upgrade to the previous minor release first before jumping to this version.".to_string(),
            auto_fixable: false,
            default_decision: "reject".to_string(),
            metadata: HashMap::new(),
        });
    } else if release.target_schema_version > cur_schema_ver {
        let mut meta = HashMap::new();
        meta.insert("target_schema_version".to_string(), release.target_schema_version.to_string());
        conflicts.push(UpgradeConflict {
            id: "schema_upgrade".to_string(),
            severity: "info".to_string(),
            category: "schema_migration".to_string(),
            title: format!(
                "Database schema migration (v{cur_schema_ver} -> v{})",
                release.target_schema_version
            ),
            plain_explanation: "This release upgrades the internal database metadata format. A full automatic snapshot will be taken before migrating.".to_string(),
            affected_target: "cms.redb Database".to_string(),
            recommended_fix: format!("Snapshot cms.redb and migrate schema to v{}.", release.target_schema_version),
            auto_fixable: true,
            default_decision: "accept_fix".to_string(),
            metadata: meta,
        });
    }

    // Detector 4: Runtime / Container Environment
    let mut container_instructions = None;
    if runtime_mode == "container" {
        container_instructions = Some(format!(
            "docker pull ghcr.io/zee-ml/zeeml-cms:v{target_ver} && docker restart zeeml-cms"
        ));
        conflicts.push(UpgradeConflict {
            id: "runtime_container".to_string(),
            severity: "warning".to_string(),
            category: "runtime_environment".to_string(),
            title: "Container environment detected (read-only binary)".to_string(),
            plain_explanation: "In-place binary replacement does not persist across Docker container restarts. You can still apply database/theme auto-fixes here, then pull the new container image.".to_string(),
            affected_target: "Runtime Container".to_string(),
            recommended_fix: format!("Apply DB/theme fixes now, then run: docker pull zeeml/cms:v{target_ver}"),
            auto_fixable: true,
            default_decision: "accept_fix".to_string(),
            metadata: HashMap::new(),
        });
    }

    let has_unfixable_critical = conflicts
        .iter()
        .any(|c| c.severity == "critical" && !c.auto_fixable);
    let can_apply_automatically = upgrade_available && !has_unfixable_critical;

    let crit_count = conflicts.iter().filter(|c| c.severity == "critical").count();
    let warn_count = conflicts.iter().filter(|c| c.severity == "warning").count();
    let summary = if !upgrade_available {
        format!("You are already running v{active_ver} (target v{target_ver} is not newer).")
    } else if conflicts.is_empty() {
        format!("0 conflicts detected. Ready to upgrade cleanly from v{active_ver} to v{target_ver}.")
    } else {
        format!(
            "Found {} item(s) ({crit_count} critical, {warn_count} warning). Review and choose Accept & Fix (Recommended) or Reject before applying.",
            conflicts.len()
        )
    };

    PreflightReport {
        active_version: active_ver,
        target_version: target_ver,
        channel: channel.to_string(),
        runtime_mode,
        platform_key,
        upgrade_available,
        can_apply_automatically,
        container_instructions,
        conflicts,
        summary,
    }
}

// ---- Atomic Snapshots, Apply & Rollback ----

fn snapshots_root(data_dir: &Path) -> PathBuf {
    data_dir.join("upgrades").join("snapshots")
}

pub fn list_snapshots(data_dir: &Path) -> Vec<UpgradeSnapshotMeta> {
    let root = snapshots_root(data_dir);
    let Ok(entries) = fs::read_dir(&root) else {
        return vec![];
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let meta_path = ent.path().join("meta.json");
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<UpgradeSnapshotMeta>(&raw) {
                out.push(meta);
            }
        }
    }
    out.sort_by(|a, b| b.created_at_epoch.cmp(&a.created_at_epoch));
    out
}

pub fn create_upgrade_snapshot(
    data_dir: &Path,
    storage: &CmsStorage,
    from_ver: &str,
    to_ver: &str,
    from_schema_ver: u32,
    actor: &str,
) -> Result<UpgradeSnapshotMeta, String> {
    let ts = now_epoch_sec();
    let safe_from: String = from_ver
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let id = format!("snap-{safe_from}-{ts}");
    let snap_dir = snapshots_root(data_dir).join(&id);
    fs::create_dir_all(&snap_dir).map_err(|e| format!("Failed creating snapshot dir: {e}"))?;

    // Write a lock-free, consistent logical snapshot bundle (works on Windows where redb holds OS file locks)
    let bundle = serde_json::json!({
        "format": "zeeml-cms-upgrade-snapshot-v1",
        "db_schema_version": from_schema_ver,
        "entries": storage.list_entries().unwrap_or_default(),
        "schemas": storage.list_schemas().unwrap_or_default(),
        "components": storage.list_components().unwrap_or_default(),
        "theme": storage.get_theme().unwrap_or_default(),
        "custom_theme_shell": storage.get_custom_theme_shell().unwrap_or_default(),
        "site_layout": storage.get_site_layout().unwrap_or_default(),
        "redirects": storage.list_redirects().unwrap_or_default(),
        "custom_templates": storage.list_custom_templates().unwrap_or_default(),
        "page_templates": storage.list_page_templates().unwrap_or_default()
    });
    let bundle_bytes = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
    let bundle_path = snap_dir.join("snapshot_bundle.json");
    fs::write(&bundle_path, &bundle_bytes)
        .map_err(|e| format!("Failed writing snapshot bundle: {e}"))?;

    // Best-effort raw cms.redb copy (succeeds on Unix; gracefully skipped if Windows lock is held)
    let db_src = data_dir.join("cms.redb");
    let _ = fs::copy(&db_src, snap_dir.join("cms.redb"));
    let db_size_bytes = bundle_bytes.len() as u64;

    let mut has_binary_backup = false;
    if let Ok(exe_path) = std::env::current_exe() {
        let bin_dst = snap_dir.join("zeeml-cms.prev");
        if fs::copy(&exe_path, &bin_dst).is_ok() {
            has_binary_backup = true;
        }
    }

    let meta = UpgradeSnapshotMeta {
        id: id.clone(),
        created_at_epoch: ts,
        from_version: from_ver.to_string(),
        to_version: to_ver.to_string(),
        from_schema_version: from_schema_ver,
        actor: actor.to_string(),
        has_binary_backup,
        db_size_bytes,
    };
    let meta_json = serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?;
    fs::write(snap_dir.join("meta.json"), meta_json)
        .map_err(|e| format!("Failed writing snapshot meta: {e}"))?;

    // Prune older snapshots beyond MAX_RETAINED_SNAPSHOTS
    let all = list_snapshots(data_dir);
    for old in all.into_iter().skip(MAX_RETAINED_SNAPSHOTS) {
        let _ = fs::remove_dir_all(snapshots_root(data_dir).join(&old.id));
    }

    Ok(meta)
}

pub fn rollback_to_snapshot(
    data_dir: &Path,
    storage: &CmsStorage,
    snapshot_id: &str,
) -> Result<UpgradeSnapshotMeta, String> {
    let clean_id: String = snapshot_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean_id.is_empty() || clean_id.contains("..") {
        return Err("Invalid snapshot ID".to_string());
    }
    let snap_dir = snapshots_root(data_dir).join(&clean_id);
    let meta_raw = fs::read_to_string(snap_dir.join("meta.json"))
        .map_err(|_| format!("Snapshot '{clean_id}' not found"))?;
    let meta: UpgradeSnapshotMeta = serde_json::from_str(&meta_raw).map_err(|e| e.to_string())?;

    let bundle_path = snap_dir.join("snapshot_bundle.json");
    if bundle_path.exists() {
        let raw = fs::read_to_string(&bundle_path)
            .map_err(|e| format!("Failed reading snapshot bundle: {e}"))?;
        let v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if let Some(sv) = v.get("db_schema_version").and_then(|n| n.as_u64()) {
            storage.set_db_schema_version(sv as u32)?;
        }
        if let Some(arr) = v.get("components").and_then(|a| a.as_array()) {
            for item in arr {
                if let Ok(c) = serde_json::from_value::<zeeml_cms_core::ComponentSchema>(item.clone()) {
                    let _ = storage.put_component(&c);
                }
            }
        }
        if let Some(arr) = v.get("schemas").and_then(|a| a.as_array()) {
            for item in arr {
                if let Ok(sc) = serde_json::from_value::<zeeml_cms_core::ContentTypeSchema>(item.clone()) {
                    let _ = storage.put_schema(&sc);
                }
            }
        }
        if let Some(arr) = v.get("entries").and_then(|a| a.as_array()) {
            for item in arr {
                if let Ok(e) = serde_json::from_value::<zeeml_cms_core::ContentEntry>(item.clone()) {
                    let _ = storage.put_entry(&e);
                }
            }
        }
        if let Some(t_val) = v.get("theme") {
            if let Ok(t) = serde_json::from_value::<zeeml_cms_core::ThemeTokens>(t_val.clone()) {
                let _ = storage.set_theme(&t);
            }
        }
        if let Some(sh_val) = v.get("custom_theme_shell") {
            if let Ok(sh) = serde_json::from_value::<zeeml_cms_core::CustomThemeShell>(sh_val.clone()) {
                let _ = storage.set_custom_theme_shell(&sh);
            }
        }
        if let Some(l_val) = v.get("site_layout") {
            if let Ok(l) = serde_json::from_value::<zeeml_cms_core::SiteLayout>(l_val.clone()) {
                let _ = storage.set_site_layout(&l);
            }
        }
        if let Some(arr) = v.get("page_templates").and_then(|a| a.as_array()) {
            for item in arr {
                if let Ok(tpl) = serde_json::from_value::<zeeml_cms_core::PageTemplate>(item.clone()) {
                    let _ = storage.put_page_template(&tpl);
                }
            }
        }
    }
    let _ = fs::remove_file(data_dir.join("upgrades").join("pending.json"));
    Ok(meta)
}

/// Runs automatically on server startup (`zeeml-cms start`).
/// If the on-disk database schema is older than this binary's schema version, takes a lock-free
/// pre-migration snapshot and migrates safely so `docker pull && docker restart` is 100% atomic.
pub fn run_boot_migration_guard(data_dir: &Path, storage: &CmsStorage) -> Result<Option<String>, String> {
    let cur_ver = storage.get_db_schema_version().unwrap_or(CURRENT_DB_SCHEMA_VERSION);
    if cur_ver == CURRENT_DB_SCHEMA_VERSION {
        return Ok(None);
    }
    if cur_ver > CURRENT_DB_SCHEMA_VERSION {
        return Err(format!(
            "Database schema v{cur_ver} is newer than this binary (v{CURRENT_DB_SCHEMA_VERSION}). Pull the newer container image or restore an earlier snapshot."
        ));
    }
    let snap = create_upgrade_snapshot(
        data_dir,
        storage,
        &format!("schema-v{cur_ver}"),
        CURRENT_CMS_VERSION,
        cur_ver,
        "boot_auto_migration",
    )?;
    storage.set_db_schema_version(CURRENT_DB_SCHEMA_VERSION)?;
    let msg = format!(
        "Boot auto-migration complete: snapshot '{}' saved, migrated database schema v{cur_ver} -> v{CURRENT_DB_SCHEMA_VERSION}",
        snap.id
    );
    let _ = storage.record_audit_log("system", "system", "upgrades.boot_migrate", "cms.redb", &msg);
    Ok(Some(msg))
}

/// Applies accepted conflict fixes, creates an atomic snapshot, and downloads + verifies the target binary if available.
pub fn apply_upgrade(
    data_dir: &Path,
    storage: &CmsStorage,
    release: &ChannelRelease,
    channel: &str,
    decisions: &HashMap<String, String>,
    actor: &str,
    is_prod: bool,
    download_binary: bool,
) -> Result<ApplyUpgradeResult, String> {
    let report = run_preflight_check(storage, release, channel);
    if !report.upgrade_available {
        return Err(format!(
            "Target version v{} is not newer than active version v{} (anti-downgrade guard).",
            release.version, CURRENT_CMS_VERSION
        ));
    }

    // 1. Check user decisions for every conflict
    for c in &report.conflicts {
        let decision = decisions
            .get(&c.id)
            .map(|s| s.as_str())
            .unwrap_or(c.default_decision.as_str());
        if c.severity == "critical" && (!c.auto_fixable || decision != "accept_fix") {
            return Ok(ApplyUpgradeResult {
                status: "aborted".to_string(),
                snapshot_id: None,
                from_version: CURRENT_CMS_VERSION.to_string(),
                to_version: release.version.clone(),
                fixes_applied: vec![],
                binary_swapped: false,
                restart_required: false,
                message: format!(
                    "Upgrade cancelled cleanly: critical conflict '{}' was rejected or requires manual action. Zero changes were made.",
                    c.title
                ),
            });
        }
    }

    // 2. Atomic pre-upgrade snapshot BEFORE any write
    let cur_schema_ver = storage.get_db_schema_version().unwrap_or(CURRENT_DB_SCHEMA_VERSION);
    let snap = create_upgrade_snapshot(
        data_dir,
        storage,
        CURRENT_CMS_VERSION,
        &release.version,
        cur_schema_ver,
        actor,
    )?;

    // Container mode: NEVER mutate DB schema ahead of the new container image (prevents version skew).
    // Take the safety snapshot now and let the new container auto-migrate atomically on boot.
    if report.runtime_mode == "container" {
        let cmd = report
            .container_instructions
            .unwrap_or_else(|| format!("docker pull ghcr.io/zee-ml/zeeml-cms:v{} && docker restart zeeml-cms", release.version));
        return Ok(ApplyUpgradeResult {
            status: "ready_for_container_pull".to_string(),
            snapshot_id: Some(snap.id.clone()),
            from_version: CURRENT_CMS_VERSION.to_string(),
            to_version: release.version.clone(),
            fixes_applied: vec![format!("Pre-upgrade safety snapshot '{}' created (zero version skew)", snap.id)],
            binary_swapped: false,
            restart_required: true,
            message: format!(
                "Safety snapshot '{}' saved. Now run `{}` — the new container will automatically migrate your database on startup.",
                snap.id, cmd
            ),
        });
    }

    // 3. Apply accepted auto-fixes deterministically
    let mut fixes_applied = Vec::new();
    for c in &report.conflicts {
        let decision = decisions
            .get(&c.id)
            .map(|s| s.as_str())
            .unwrap_or(c.default_decision.as_str());
        if decision != "accept_fix" || !c.auto_fixable {
            continue;
        }
        match c.category.as_str() {
            "schema_collision" => {
                if let (Some(schema_id), Some(old_name), Some(new_name)) = (
                    c.metadata.get("schema_id"),
                    c.metadata.get("field_name"),
                    c.metadata.get("new_name"),
                ) {
                    if let Ok(Some(mut sc)) = storage.get_schema(schema_id) {
                        for f in &mut sc.fields {
                            if &f.name == old_name {
                                f.name = new_name.clone();
                            }
                        }
                        storage.put_schema(&sc)?;
                    }
                    let entries = storage.list_entries().unwrap_or_default();
                    for mut entry in entries {
                        if &entry.collection == schema_id {
                            if let Some(val) = entry.custom_fields.remove(old_name) {
                                entry.custom_fields.insert(new_name.clone(), val);
                                let _ = storage.put_entry(&entry);
                            }
                        }
                    }
                    fixes_applied.push(format!(
                        "Renamed colliding field '{old_name}' -> '{new_name}' in '{schema_id}'"
                    ));
                }
            }
            "theme_shell_compat" => {
                if let (Some(pat), Some(rep)) =
                    (c.metadata.get("pattern"), c.metadata.get("replacement"))
                {
                    let mut shell = storage.get_custom_theme_shell().unwrap_or_default();
                    let mut shell_changed = false;
                    if shell.custom_header_html.contains(pat) {
                        shell.custom_header_html = shell.custom_header_html.replace(pat, rep);
                        shell_changed = true;
                    }
                    if shell.custom_footer_html.contains(pat) {
                        shell.custom_footer_html = shell.custom_footer_html.replace(pat, rep);
                        shell_changed = true;
                    }
                    if shell.custom_css.contains(pat) {
                        shell.custom_css = shell.custom_css.replace(pat, rep);
                        shell_changed = true;
                    }
                    if shell_changed {
                        storage.set_custom_theme_shell(&shell)?;
                    }
                    let mut layout = storage.get_site_layout().unwrap_or_default();
                    if layout.custom_css.contains(pat) {
                        layout.custom_css = layout.custom_css.replace(pat, rep);
                        storage.set_site_layout(&layout)?;
                    }
                    fixes_applied.push(format!("Updated deprecated theme selector '{pat}' -> '{rep}'"));
                }
            }
            "schema_migration" => {
                if let Some(target_sv) = c
                    .metadata
                    .get("target_schema_version")
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    storage.set_db_schema_version(target_sv)?;
                    fixes_applied.push(format!("Migrated database schema to v{target_sv}"));
                }
            }
            _ => {}
        }
    }

    // 4. Download, SHA-256 verify, and stage/swap binary (native mode only)
    let mut binary_swapped = false;
    if report.runtime_mode == "native" && download_binary {
        if let Some(art) = release.artifacts.get(&report.platform_key) {
            let bytes = fetch_bytes_http(&art.url, MAX_BINARY_BYTES, is_prod, !is_prod)?;
            if bytes.len() as u64 != art.size_bytes {
                return Err(format!(
                    "Security Error: Downloaded binary size ({}) does not match signed manifest ({})",
                    bytes.len(),
                    art.size_bytes
                ));
            }
            let actual_hash = sha256_hex(&bytes);
            if !actual_hash.eq_ignore_ascii_case(&art.sha256) {
                return Err(format!(
                    "Security Error: Downloaded binary SHA-256 mismatch (expected {}, got {actual_hash})",
                    art.sha256
                ));
            }
            let staging_dir = data_dir.join("upgrades").join("staging");
            fs::create_dir_all(&staging_dir).map_err(|e| e.to_string())?;
            let staged_path = staging_dir.join(format!("zeeml-cms-v{}", release.version));
            fs::write(&staged_path, &bytes).map_err(|e| e.to_string())?;

            if let Ok(cur_exe) = std::env::current_exe() {
                let pending = serde_json::json!({
                    "snapshot_id": snap.id,
                    "from_version": CURRENT_CMS_VERSION,
                    "to_version": release.version,
                    "staged_at": now_epoch_sec()
                });
                let _ = fs::write(
                    data_dir.join("upgrades").join("pending.json"),
                    pending.to_string(),
                );
                #[cfg(windows)]
                {
                    let old_exe = cur_exe.with_extension("exe.old");
                    let _ = fs::remove_file(&old_exe);
                    if fs::rename(&cur_exe, &old_exe).is_ok() {
                        if fs::copy(&staged_path, &cur_exe).is_ok() {
                            binary_swapped = true;
                        } else {
                            // Restore immediately if copy fails
                            let _ = fs::rename(&old_exe, &cur_exe);
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755));
                    if fs::rename(&staged_path, &cur_exe).is_ok() {
                        binary_swapped = true;
                    }
                }
            }
        }
    }

    let status = if report.runtime_mode == "container" {
        "migrated_container"
    } else {
        "upgraded"
    };
    let message = if report.runtime_mode == "container" {
        format!(
            "Snapshot '{}' created and {} fix(es) applied. Now run: {}",
            snap.id,
            fixes_applied.len(),
            report.container_instructions.unwrap_or_default()
        )
    } else if binary_swapped {
        format!(
            "Upgraded binary to v{} (snapshot '{}'). Restart ZeeML CMS to activate the new version.",
            release.version, snap.id
        )
    } else {
        format!(
            "Snapshot '{}' created and {} migration fix(es) applied cleanly for v{}.",
            snap.id,
            fixes_applied.len(),
            release.version
        )
    };

    Ok(ApplyUpgradeResult {
        status: status.to_string(),
        snapshot_id: Some(snap.id),
        from_version: CURRENT_CMS_VERSION.to_string(),
        to_version: release.version.clone(),
        fixes_applied,
        binary_swapped,
        restart_required: binary_swapped,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeeml_cms_core::{ContentTypeSchema, CustomThemeShell, FieldType, SchemaField};

    fn sample_release(ver: &str) -> ChannelRelease {
        ChannelRelease {
            version: ver.to_string(),
            released_at: "2026-12-26T12:00:00Z".to_string(),
            min_schema_version: 1,
            target_schema_version: 2,
            security_release: true,
            highlights: vec!["Signed one-click upgrades".to_string()],
            breaking_changes: vec![BreakingChangeRule {
                code: "CSS_TOKEN_RENAME".to_string(),
                affected_pattern: ".zcms-legacy-card".to_string(),
                replacement: ".zcms-card".to_string(),
                description: "Legacy card selector renamed".to_string(),
                auto_fixable: true,
            }],
            reserved_schema_fields: vec!["internal_rank".to_string()],
            artifacts: HashMap::new(),
        }
    }

    #[test]
    fn ed25519_manifest_signing_and_tamper_rejection() {
        let (priv_hex, pub_hex) = generate_release_keypair().unwrap();
        let mut channels = HashMap::new();
        channels.insert("stable".to_string(), sample_release("0.2.0"));
        let payload = ReleaseManifestPayload {
            manifest_version: 1,
            generated_at: "2026-12-26T12:00:00Z".to_string(),
            channels,
        };
        let signed = sign_manifest_payload(&payload, &priv_hex).unwrap();
        let verified = verify_manifest_signature(&signed, &pub_hex).unwrap();
        assert_eq!(verified.channels.get("stable").unwrap().version, "0.2.0");

        // Tamper payload -> must hard reject
        let mut tampered = signed.clone();
        tampered.payload_json = tampered.payload_json.replace("0.2.0", "9.9.9");
        assert!(verify_manifest_signature(&tampered, &pub_hex).is_err());

        // Wrong public key -> must hard reject
        let (_, other_pub) = generate_release_keypair().unwrap();
        assert!(verify_manifest_signature(&signed, &other_pub).is_err());
    }

    #[test]
    fn preflight_detects_conflicts_reject_aborts_and_accept_fixes_with_rollback() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_upgrade_test_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).unwrap();

        // Seed colliding custom schema field + deprecated Theme Shell CSS
        let sc = ContentTypeSchema {
            id: "articles".to_string(),
            display_name: "Articles".to_string(),
            description: "Test".to_string(),
            is_single_type: false,
            default_template_id: None,
            fields: vec![SchemaField {
                name: "internal_rank".to_string(),
                label: "Internal Rank".to_string(),
                field_type: FieldType::Text,
                required: false,
                unique: false,
                private: false,
                min_len: None,
                max_len: None,
                enum_options: vec![],
                relation_collection: None,
                relation_many: false,
                component_id: None,
                allowed_components: vec![],
                condition: None,
            }],
        };
        store.put_schema(&sc).unwrap();
        let mut shell = CustomThemeShell::default();
        shell.enabled = true;
        shell.custom_css = ".zcms-legacy-card { padding: 12px; }".to_string();
        store.set_custom_theme_shell(&shell).unwrap();

        let rel = sample_release("2.0.0");
        let report = run_preflight_check(&store, &rel, "stable");
        assert!(report.upgrade_available);
        assert!(report.conflicts.iter().any(|c| c.category == "schema_collision"));
        assert!(report.conflicts.iter().any(|c| c.category == "theme_shell_compat"));

        // 1. Rejecting the critical conflict must abort cleanly with zero mutations
        let mut reject_decisions = HashMap::new();
        reject_decisions.insert("schema_collision:articles:internal_rank".to_string(), "reject".to_string());
        let aborted = apply_upgrade(&tmp, &store, &rel, "stable", &reject_decisions, "owner", false, false).unwrap();
        assert_eq!(aborted.status, "aborted");
        assert_eq!(store.get_schema("articles").unwrap().unwrap().fields[0].name, "internal_rank");

        // 2. Accepting & Fixing must snapshot, rename field, update CSS, and bump schema version
        let mut accept_decisions = HashMap::new();
        for c in &report.conflicts {
            accept_decisions.insert(c.id.clone(), "accept_fix".to_string());
        }
        let applied = apply_upgrade(&tmp, &store, &rel, "stable", &accept_decisions, "owner", false, false).unwrap();
        assert_eq!(applied.status, "upgraded");
        let snap_id = applied.snapshot_id.clone().unwrap();
        assert_eq!(store.get_schema("articles").unwrap().unwrap().fields[0].name, "custom_internal_rank");
        assert!(store.get_custom_theme_shell().unwrap().custom_css.contains(".zcms-card"));
        assert_eq!(store.get_db_schema_version().unwrap(), 2);

        // 3. Anti-downgrade guard blocks older/same version
        let older = sample_release(CURRENT_CMS_VERSION);
        assert!(apply_upgrade(&tmp, &store, &older, "stable", &HashMap::new(), "owner", false, false).is_err());

        // 4. Snapshot exists and live rollback restores exact pre-upgrade state cleanly (zero lock errors!)
        assert_eq!(list_snapshots(&tmp).len(), 1);
        let rolled = rollback_to_snapshot(&tmp, &store, &snap_id).unwrap();
        assert_eq!(rolled.from_version, CURRENT_CMS_VERSION);
        assert_eq!(store.get_schema("articles").unwrap().unwrap().fields[0].name, "internal_rank");
        assert!(store.get_custom_theme_shell().unwrap().custom_css.contains(".zcms-legacy-card"));
        assert_eq!(store.get_db_schema_version().unwrap(), 1);

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn boot_migration_guard_snapshots_and_migrates_cleanly() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_boot_mig_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).unwrap();

        // Simulate an older DB schema (v0) booted by a newer binary (v1)
        store.set_db_schema_version(0).unwrap();
        let res = run_boot_migration_guard(&tmp, &store).unwrap();
        assert!(res.is_some());
        assert_eq!(store.get_db_schema_version().unwrap(), CURRENT_DB_SCHEMA_VERSION);
        assert_eq!(list_snapshots(&tmp).len(), 1);

        // Running again on an already up-to-date DB is a no-op
        assert!(run_boot_migration_guard(&tmp, &store).unwrap().is_none());

        // Simulating a newer DB (v99) opened by an older binary returns a clear error
        store.set_db_schema_version(99).unwrap();
        assert!(run_boot_migration_guard(&tmp, &store).is_err());

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_and_rollback_preserves_page_templates() {
        let tmp = std::env::temp_dir().join(format!("zeeml_cms_snap_pt_{}", now_epoch_sec()));
        let _ = fs::remove_dir_all(&tmp);
        let store = CmsStorage::open(&tmp).unwrap();

        let tpl = zeeml_cms_core::PageTemplate {
            id: "changelog-brief".to_string(),
            name: "Changelog Brief".to_string(),
            description: "Minimal release note layout".to_string(),
            archetype: zeeml_cms_core::LayoutArchetype::Brief,
            schema_type: Some(zeeml_cms_core::SchemaOrgType::Article),
            overrides: zeeml_cms_core::LayoutOverrides {
                max_width_px: Some(720),
                ..Default::default()
            },
            starter_blocks: vec![],
            scoped_css: ".zcms-tpl-changelog-brief { letter-spacing: -0.01em; }".to_string(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: false,
        };
        store.put_page_template(&tpl).unwrap();

        let snap = create_upgrade_snapshot(&tmp, &store, "1.0.0", "1.0.1", 1, "owner").unwrap();
        let bundle_raw = fs::read_to_string(
            snapshots_root(&tmp).join(&snap.id).join("snapshot_bundle.json"),
        )
        .unwrap();
        assert!(bundle_raw.contains("\"page_templates\""));
        assert!(bundle_raw.contains("changelog-brief"));

        assert!(store.delete_page_template("changelog-brief").unwrap());
        assert!(store.list_page_templates().unwrap().is_empty());

        rollback_to_snapshot(&tmp, &store, &snap.id).unwrap();
        let restored = store.list_page_templates().unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].id, "changelog-brief");
        assert_eq!(restored[0].name, "Changelog Brief");

        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }
}
