//! Built-in Zero-Dependency Model Context Protocol (MCP) Server for ZeeML CMS.
//!
//! Exposes dual transports inside the single `zeeml-cms` binary:
//!   1. Streamable HTTP: `POST /mcp` (shares live `Arc<CmsStorage>`, auth, RBAC, webhooks & audit logs)
//!   2. Local Stdio Bridge: `zeeml-cms mcp [--url http://127.0.0.1:5090] [--token <key>]`
//!      or offline `--direct` mode against `cfg.data_dir`.
//!
//! Security boundaries:
//!   - Reuses `resolve_identity` and `log_audit` from `server.rs`.
//!   - Never exposes `admin:full` operations (users, API tokens, binary upgrades, backups).
//!   - Every mutating tool logs `mcp:<tool_name>` in `AUDIT_LOGS_TABLE` and preserves revisions.

use crate::ai::{self, AiSlotGuard};
use crate::config::CmsConfig;
use crate::http_client::{connect_tls, decode_chunked_body_bounded, parse_http_url};
use crate::server::{log_audit, now_iso_utc, AuthIdentity};
use crate::storage::{CmsStorage, RedirectRule};
use crate::webhooks::dispatch_webhooks_async;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use zeeml_cms_core::{
    analyze_site_health_with_templates, audit_entry, is_builtin_page_template_id,
    list_builtin_page_templates, render_document_html_with_template, render_entry_markdown,
    resolve_effective_template, validate_entry, validate_entry_against_schema_with_components,
    validate_page_template, Block, ContentEntry, EntryStatus, LayoutOverrides, PageTemplate,
    RedirectInfo, SeoMeta,
};

const SUPPORTED_PROTOCOLS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL: &str = "2025-03-26";
const MAX_HTTP_PROXY_BODY: usize = 4 * 1024 * 1024;
const MAX_HTTP_PROXY_HEADERS: usize = 32 * 1024;

/// Entry point for both HTTP `POST /mcp` and stdio `zeeml-cms mcp --direct`.
/// Returns `None` for JSON-RPC notifications (no `id` field).
pub(crate) fn handle_jsonrpc_bytes(
    raw: &[u8],
    cfg: &CmsConfig,
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
) -> Option<String> {
    let parsed: Value = match serde_json::from_slice(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(
                jsonrpc_error(Value::Null, -32700, &format!("Parse error: {e}")).to_string(),
            );
        }
    };

    if let Some(arr) = parsed.as_array() {
        if arr.is_empty() {
            return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: empty batch").to_string());
        }
        let mut out = Vec::new();
        for item in arr {
            if let Some(resp) = handle_single_request(item, cfg, storage, identity) {
                out.push(resp);
            }
        }
        return if out.is_empty() {
            None
        } else {
            Some(Value::Array(out).to_string())
        };
    }

    handle_single_request(&parsed, cfg, storage, identity).map(|v| v.to_string())
}

fn handle_single_request(
    req: &Value,
    cfg: &CmsConfig,
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
) -> Option<Value> {
    let obj = match req.as_object() {
        Some(o) => o,
        None => return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request: expected object")),
    };

    let id_opt = obj.get("id").cloned();
    let is_notification = id_opt.is_none();
    let id = id_opt.unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return if is_notification {
            None
        } else {
            Some(jsonrpc_error(id, -32600, "Invalid Request: jsonrpc must be \"2.0\""))
        };
    }

    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return if is_notification {
                None
            } else {
                Some(jsonrpc_error(id, -32600, "Invalid Request: missing method"))
            };
        }
    };

    // Notifications produce no response payload
    if is_notification || method.starts_with("notifications/") {
        return None;
    }

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => handle_initialize(&id, &params),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => {
            if !identity_allows_mcp(identity, "entries:read")
                && !identity_allows_mcp(identity, "seo:read")
            {
                return Some(jsonrpc_error(
                    id,
                    -32001,
                    "Forbidden: token/role lacks read permission to list MCP tools",
                ));
            }
            jsonrpc_ok(id, json!({ "tools": build_tool_catalog(cfg) }))
        }
        "tools/call" => handle_tools_call(&id, &params, cfg, storage, identity),
        "resources/list" => handle_resources_list(&id, cfg, storage, identity),
        "resources/templates/list" => handle_resource_templates_list(&id, identity),
        "resources/read" => handle_resources_read(&id, &params, cfg, storage, identity),
        _ => jsonrpc_error(id, -32601, &format!("Method not found: {method}")),
    };
    Some(resp)
}

fn handle_initialize(id: &Value, params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_PROTOCOL);
    let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
        requested
    } else {
        DEFAULT_PROTOCOL
    };
    jsonrpc_ok(
        id.clone(),
        json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false }
            },
            "serverInfo": {
                "name": "zeeml-cms",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "Manage a ZeeML CMS site: list/read/create/update structured pages with per-page layouts, run 24-point SEO audits and whole-site health checks (including layout monotony), manage redirects and custom PageTemplates, and inspect revisions. Admin-only operations (users, API tokens, binary upgrades, backups) are intentionally excluded."
        }),
    )
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_ok(value: Value) -> Value {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

fn identity_allows_mcp(identity: &AuthIdentity, required_perm: &str) -> bool {
    match identity {
        AuthIdentity::EnvMasterToken => true,
        AuthIdentity::TransferToken(_) => false,
        AuthIdentity::Anonymous => true, // Only reached when server auth_enforced is false (dev mode)
        AuthIdentity::AdminSession(user) => match user.role.as_str() {
            "super_admin" | "editor" => true,
            "author" => matches!(required_perm, "entries:read" | "seo:read" | "entries:write"),
            _ => false,
        },
        AuthIdentity::ScopedToken(tok) => match tok.scope.as_str() {
            "full_access" => true,
            "read_only" => matches!(required_perm, "entries:read" | "seo:read"),
            "custom" => tok
                .permissions
                .iter()
                .any(|p| p == required_perm || p == "*"),
            _ => false,
        },
    }
}

fn required_perm_for_tool(name: &str) -> Option<&'static str> {
    match name {
        "list_pages"
        | "get_page"
        | "list_revisions"
        | "list_page_templates"
        | "list_schemas"
        | "list_redirects" => Some("entries:read"),
        "upsert_page"
        | "set_page_status"
        | "delete_page"
        | "restore_revision"
        | "ai_grammar_or_rewrite"
        | "ai_originality_check" => Some("entries:write"),
        "audit_page_seo" | "get_site_health" | "get_crawler_pulse" => Some("seo:read"),
        "upsert_page_template" | "upsert_redirect" | "preview_migration" | "commit_migration" => {
            Some("settings:write")
        }
        _ => None,
    }
}

fn is_author_session(identity: &AuthIdentity) -> bool {
    matches!(identity, AuthIdentity::AdminSession(u) if u.role == "author")
}

fn normalize_slug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let no_trail = trimmed.trim_end_matches('/');
    if no_trail.starts_with('/') {
        no_trail.to_string()
    } else {
        format!("/{no_trail}")
    }
}

fn parse_status(raw: &str) -> Result<(EntryStatus, Option<String>), String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "draft" => Ok((EntryStatus::Draft, None)),
        "in_review" | "review" => Ok((EntryStatus::Draft, Some("in_review".to_string()))),
        "published" | "live" => Ok((EntryStatus::Published, None)),
        "archived" => Ok((EntryStatus::Archived, None)),
        other => Err(format!(
            "Invalid status '{other}'. Expected one of: draft, in_review, published, archived."
        )),
    }
}

fn build_tool_catalog(cfg: &CmsConfig) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "list_pages",
            "description": "List pages and entries in ZeeML CMS with optional collection, status, and search filters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": { "type": "string", "description": "Optional collection/group filter (e.g., pages, guides, blog)." },
                    "status": { "type": "string", "enum": ["draft", "in_review", "published", "archived"] },
                    "search": { "type": "string", "description": "Case-insensitive substring match against slug or SEO title." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                }
            }
        }),
        json!({
            "name": "get_page",
            "description": "Read a single page by slug, including full structured blocks, SEO metadata, effective template, and Markdown twin.",
            "inputSchema": {
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string", "description": "Page URL path such as '/' or '/guides/deploy-production'." }
                }
            }
        }),
        json!({
            "name": "upsert_page",
            "description": "Create or update a structured page in ZeeML CMS. Validates blocks and any matching schema, saves a revision snapshot automatically, dispatches webhooks, and returns the live 24-point SEO audit score.",
            "inputSchema": {
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string" },
                    "title": { "type": "string", "description": "SEO title (25-65 chars recommended)." },
                    "description": { "type": "string", "description": "Meta description (110-160 chars recommended)." },
                    "collection": { "type": "string", "default": "pages" },
                    "status": { "type": "string", "enum": ["draft", "in_review", "published", "archived"] },
                    "template_id": { "type": ["string", "null"], "description": "Built-in layout (standard, editorial, docs-toc, brief, feature, landing) or custom PageTemplate ID." },
                    "layout_overrides": { "type": ["object", "null"] },
                    "author": { "type": ["string", "null"] },
                    "excerpt": { "type": ["string", "null"] },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "seo": { "type": "object", "description": "Optional full SeoMeta object (title, description, canonical_path, robots, og_image, og_image_alt)." },
                    "blocks": { "type": "array", "description": "Typed ContentEntry block objects (hero, rich_text, feature_grid, faq, comparison_table, code_block, callout, etc.)." },
                    "custom_fields": { "type": "object" },
                    "publish_at": { "type": ["string", "null"] },
                    "unpublish_at": { "type": ["string", "null"] }
                }
            }
        }),
        json!({
            "name": "set_page_status",
            "description": "Transition a page between draft, in_review, published, or archived states (optionally setting scheduled publish_at / unpublish_at ISO timestamps).",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "status"],
                "properties": {
                    "slug": { "type": "string" },
                    "status": { "type": "string", "enum": ["draft", "in_review", "published", "archived"] },
                    "publish_at": { "type": ["string", "null"] },
                    "unpublish_at": { "type": ["string", "null"] },
                    "review_note": { "type": ["string", "null"] }
                }
            }
        }),
        json!({
            "name": "delete_page",
            "description": "Delete a page by slug. Protects the homepage ('/') from accidental deletion.",
            "inputSchema": {
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "list_revisions",
            "description": "List saved revision snapshots for a page slug (newest first).",
            "inputSchema": {
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }
                }
            }
        }),
        json!({
            "name": "restore_revision",
            "description": "Restore a page to a previously saved revision snapshot by rev_id.",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "rev_id"],
                "properties": {
                    "slug": { "type": "string" },
                    "rev_id": { "type": "integer", "minimum": 1 }
                }
            }
        }),
        json!({
            "name": "audit_page_seo",
            "description": "Render a page with its effective template and run ZeeML CMS's 24-point SEO audit (title length, meta description, single H1, heading hierarchy, canonical, JSON-LD).",
            "inputSchema": {
                "type": "object",
                "required": ["slug"],
                "properties": {
                    "slug": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "get_site_health",
            "description": "Run whole-site health analysis across all pages, redirects, and templates: orphan pages, broken internal links, redirect chains, duplicate titles, and layout monotony warnings.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "get_crawler_pulse",
            "description": "Get live search and AI crawler telemetry: verified vs spoofed hits, daily trends, slowest bot URLs, crawl budget waste breakdown, stale published pages, and ingestion diagnostics.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "list_redirects",
            "description": "List all configured 301/302 URL redirect rules.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "upsert_redirect",
            "description": "Create or update a 301 or 302 URL redirect rule (blocks self-redirects).",
            "inputSchema": {
                "type": "object",
                "required": ["from_path", "to_path"],
                "properties": {
                    "from_path": { "type": "string" },
                    "to_path": { "type": "string" },
                    "status_code": { "type": "integer", "enum": [301, 302], "default": 301 }
                }
            }
        }),
        json!({
            "name": "list_page_templates",
            "description": "List all 6 built-in layout archetypes and all user-defined custom PageTemplates.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "upsert_page_template",
            "description": "Create or update a reusable custom PageTemplate (scoped CSS, reading width, dynamic JSON-LD schema type). Built-in archetype IDs cannot be overwritten.",
            "inputSchema": {
                "type": "object",
                "required": ["template"],
                "properties": {
                    "template": { "type": "object", "description": "Valid PageTemplate JSON object." }
                }
            }
        }),
        json!({
            "name": "list_schemas",
            "description": "List all custom content type schemas (Custom Data Types) configured in ZeeML CMS.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "preview_migration",
            "description": "Dry-run a CMS migration (wordpress_wxr, wordpress_api, ghost_json, markdown, csv_json, or sitemap) with zero writes. Returns entry diffs, auto-301 redirect plan, media URLs, warnings, and projected SEO scores.",
            "inputSchema": {
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "enum": ["wordpress_wxr", "wordpress_api", "ghost_json", "markdown", "csv_json", "sitemap"] },
                    "raw_content": { "type": "string" },
                    "markdown_files": { "type": "array" },
                    "site_url": { "type": "string" },
                    "max_pages": { "type": "integer" },
                    "path_filter": { "type": "string" },
                    "field_mapping": { "type": "object" },
                    "options": { "type": "object" }
                }
            }
        }),
        json!({
            "name": "commit_migration",
            "description": "Commit a CMS migration with an automatic pre-migration snapshot for rollback, persisting converted entries, auto-301 redirects, and optional media.",
            "inputSchema": {
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "enum": ["wordpress_wxr", "wordpress_api", "ghost_json", "markdown", "csv_json", "sitemap"] },
                    "raw_content": { "type": "string" },
                    "markdown_files": { "type": "array" },
                    "site_url": { "type": "string" },
                    "max_pages": { "type": "integer" },
                    "path_filter": { "type": "string" },
                    "field_mapping": { "type": "object" },
                    "options": { "type": "object" }
                }
            }
        }),
    ];

    if cfg.ai_sidecar_url.is_some() {
        tools.push(json!({
            "name": "ai_grammar_or_rewrite",
            "description": "Run the optional self-hosted writing assistant for grammar fixes or tone rewrites, returning original text, revised text, and word diff.",
            "inputSchema": {
                "type": "object",
                "required": ["mode", "text"],
                "properties": {
                    "mode": { "type": "string", "enum": ["grammar", "rewrite"] },
                    "text": { "type": "string" },
                    "tone": { "type": "string", "enum": ["clear", "concise", "formal", "natural"], "default": "clear" }
                }
            }
        }));
        tools.push(json!({
            "name": "ai_originality_check",
            "description": "Run the optional self-hosted originality check on draft copy (minimum 5 words).",
            "inputSchema": {
                "type": "object",
                "required": ["text"],
                "properties": {
                    "text": { "type": "string" }
                }
            }
        }));
    }

    tools
}

fn handle_tools_call(
    id: &Value,
    params: &Value,
    cfg: &CmsConfig,
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
) -> Value {
    let tool_name = match params.get("name").and_then(|v| v.as_str()) {
        Some(n) => n,
        None => return jsonrpc_error(id.clone(), -32602, "Invalid params: missing tool name"),
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

    let Some(req_perm) = required_perm_for_tool(tool_name) else {
        return jsonrpc_error(id.clone(), -32602, &format!("Unknown tool: {tool_name}"));
    };
    if !identity_allows_mcp(identity, req_perm) {
        return jsonrpc_error(
            id.clone(),
            -32001,
            &format!("Forbidden: token/role lacks required permission '{req_perm}' for tool '{tool_name}'"),
        );
    }

    // Hide/reject optional AI tools if sidecar is not configured
    if matches!(tool_name, "ai_grammar_or_rewrite" | "ai_originality_check")
        && cfg.ai_sidecar_url.is_none()
    {
        return jsonrpc_ok(
            id.clone(),
            tool_err("Optional writing assistant sidecar is not configured (set ZEEML_AI_URL)."),
        );
    }

    let result = match tool_name {
        "list_pages" => exec_list_pages(storage, &args),
        "get_page" => exec_get_page(cfg, storage, &args),
        "upsert_page" => exec_upsert_page(cfg, storage, identity, &args),
        "set_page_status" => exec_set_page_status(storage, identity, &args),
        "delete_page" => exec_delete_page(storage, identity, &args),
        "list_revisions" => exec_list_revisions(storage, &args),
        "restore_revision" => exec_restore_revision(storage, identity, &args),
        "audit_page_seo" => exec_audit_page_seo(cfg, storage, &args),
        "get_site_health" => exec_get_site_health(cfg, storage),
        "get_crawler_pulse" => exec_get_crawler_pulse(cfg, storage),
        "list_redirects" => exec_list_redirects(storage),
        "upsert_redirect" => exec_upsert_redirect(storage, identity, &args),
        "list_page_templates" => exec_list_page_templates(storage),
        "upsert_page_template" => exec_upsert_page_template(storage, identity, &args),
        "list_schemas" => exec_list_schemas(storage),
        "preview_migration" => exec_preview_migration(cfg, storage, &args),
        "commit_migration" => exec_commit_migration(cfg, storage, identity, &args),
        "ai_grammar_or_rewrite" => exec_ai_grammar_or_rewrite(cfg, &args),
        "ai_originality_check" => exec_ai_originality_check(cfg, &args),
        _ => unreachable!(),
    };
    jsonrpc_ok(id.clone(), result)
}

fn exec_list_pages(storage: &CmsStorage, args: &Value) -> Value {
    let collection_f = args.get("collection").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let status_f = args.get("status").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let search_f = args.get("search").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase());
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 200) as usize;

    let mut entries = match storage.list_entries() {
        Ok(list) => list,
        Err(e) => return tool_err(format!("Failed to list entries: {e}")),
    };
    entries.retain(|e| {
        if let Some(ref c) = collection_f {
            if e.collection.to_ascii_lowercase() != *c {
                return false;
            }
        }
        if let Some(ref st) = status_f {
            let eff = if st == "in_review" {
                e.review_stage.as_deref() == Some("in_review")
            } else {
                match e.status {
                    EntryStatus::Draft => st == "draft",
                    EntryStatus::Published => st == "published",
                    EntryStatus::Archived => st == "archived",
                }
            };
            if !eff {
                return false;
            }
        }
        if let Some(ref q) = search_f {
            if !q.is_empty()
                && !e.slug.to_ascii_lowercase().contains(q)
                && !e.seo.title.to_ascii_lowercase().contains(q)
            {
                return false;
            }
        }
        true
    });
    let total = entries.len();
    let summaries: Vec<Value> = entries
        .into_iter()
        .take(limit)
        .map(|e| {
            json!({
                "slug": e.slug,
                "title": e.seo.title,
                "collection": e.collection,
                "status": e.status,
                "review_stage": e.review_stage,
                "template_id": e.template_id,
                "updated_at": e.updated_at,
                "block_count": e.blocks.len()
            })
        })
        .collect();
    tool_ok(json!({ "total": total, "returned": summaries.len(), "pages": summaries }))
}

fn exec_get_page(cfg: &CmsConfig, storage: &CmsStorage, args: &Value) -> Value {
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let slug = normalize_slug(raw_slug);
    match storage.get_entry_by_slug(&slug) {
        Ok(Some(entry)) => {
            let schemas = storage.list_schemas().unwrap_or_default();
            let custom_tpls = storage.list_page_templates().unwrap_or_default();
            let eff = resolve_effective_template(&entry, &schemas, &custom_tpls);
            let md = render_entry_markdown(&entry);
            tool_ok(json!({
                "site_url": cfg.site_url,
                "entry": entry,
                "effective_template_id": eff.id,
                "effective_archetype": eff.archetype.as_str(),
                "markdown": md
            }))
        }
        Ok(None) => tool_err(format!("Page not found for slug '{slug}'.")),
        Err(e) => tool_err(format!("Storage error: {e}")),
    }
}

fn exec_upsert_page(
    cfg: &CmsConfig,
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
    args: &Value,
) -> Value {
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let slug = normalize_slug(raw_slug);
    let now = now_iso_utc();
    let existing = storage.get_entry_by_slug(&slug).ok().flatten();
    let is_new = existing.is_none();

    if is_author_session(identity) {
        if existing.as_ref().map(|e| e.status == EntryStatus::Published).unwrap_or(false) {
            return tool_err("Forbidden: Author role cannot overwrite or unpublish an already-published page.");
        }
        let wants_pub_sched = args
            .get("publish_at")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let wants_unpub_sched = args
            .get("unpublish_at")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if wants_pub_sched || wants_unpub_sched {
            return tool_err("Forbidden: Author role cannot set publish_at or unpublish_at.");
        }
    }

    let mut entry = existing.unwrap_or_else(|| {
        let clean_id = slug.trim_matches('/').replace('/', "_");
        ContentEntry {
        id: if clean_id.is_empty() { "home".to_string() } else { format!("mcp_{clean_id}") },
        collection: "pages".to_string(),
        slug: slug.clone(),
        status: EntryStatus::Draft,
        seo: SeoMeta {
            title: "Untitled Page".to_string(),
            description: String::new(),
            canonical_path: slug.clone(),
            robots: None,
            og_image: None,
            og_image_alt: None,
            extra_json_ld: None,
        },
        author: None,
        tags: Vec::new(),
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
        blocks: Vec::new(),
        published_at: now.clone(),
        updated_at: now.clone(),
        }
    });
    if entry.id == "mcp_" {
        entry.id = "home".to_string();
    }
    entry.slug = slug.clone();

    if let Some(c) = args.get("collection").and_then(|v| v.as_str()) {
        if !c.trim().is_empty() {
            entry.collection = c.trim().to_string();
        }
    }
    if let Some(seo_val) = args.get("seo") {
        match serde_json::from_value::<SeoMeta>(seo_val.clone()) {
            Ok(s) => entry.seo = s,
            Err(e) => return tool_err(format!("Invalid seo object: {e}")),
        }
    }
    if let Some(t) = args.get("title").and_then(|v| v.as_str()) {
        entry.seo.title = t.trim().to_string();
    }
    if let Some(d) = args.get("description").and_then(|v| v.as_str()) {
        entry.seo.description = d.trim().to_string();
    }
    if entry.seo.canonical_path.trim().is_empty() {
        entry.seo.canonical_path = slug.clone();
    }

    if let Some(st_raw) = args.get("status").and_then(|v| v.as_str()) {
        match parse_status(st_raw) {
            Ok((status, rev_stage)) => {
                if is_author_session(identity) && status == EntryStatus::Published {
                    return tool_err("Forbidden: Author role cannot publish directly; use status 'draft' or 'in_review'.");
                }
                entry.status = status;
                entry.review_stage = rev_stage;
                if entry.status == EntryStatus::Published && entry.published_at.is_empty() {
                    entry.published_at = now.clone();
                }
            }
            Err(msg) => return tool_err(msg),
        }
    }

    if let Some(tpl_val) = args.get("template_id") {
        entry.template_id = if tpl_val.is_null() {
            None
        } else {
            tpl_val.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };
    }
    if let Some(ov_val) = args.get("layout_overrides") {
        if ov_val.is_null() {
            entry.layout_overrides = None;
        } else {
            match serde_json::from_value::<LayoutOverrides>(ov_val.clone()) {
                Ok(ov) => entry.layout_overrides = Some(ov),
                Err(e) => return tool_err(format!("Invalid layout_overrides: {e}")),
            }
        }
    }
    if let Some(author_val) = args.get("author") {
        entry.author = author_val.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(exc_val) = args.get("excerpt") {
        entry.excerpt = exc_val.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(tags_val) = args.get("tags") {
        match serde_json::from_value::<Vec<String>>(tags_val.clone()) {
            Ok(tags) => entry.tags = tags,
            Err(e) => return tool_err(format!("Invalid tags array: {e}")),
        }
    }
    if let Some(blocks_val) = args.get("blocks") {
        match serde_json::from_value::<Vec<Block>>(blocks_val.clone()) {
            Ok(blocks) => entry.blocks = blocks,
            Err(e) => return tool_err(format!("Invalid blocks array: {e}")),
        }
    }
    if let Some(cf_val) = args.get("custom_fields") {
        match serde_json::from_value::<BTreeMap<String, Value>>(cf_val.clone()) {
            Ok(cf) => entry.custom_fields = cf,
            Err(e) => return tool_err(format!("Invalid custom_fields object: {e}")),
        }
    }
    if let Some(pub_at) = args.get("publish_at") {
        entry.publish_at = pub_at.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(unpub_at) = args.get("unpublish_at") {
        entry.unpublish_at = unpub_at.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    entry.updated_at = now;

    if let Err(errs) = validate_entry(&entry) {
        return tool_err(format!("Validation failed: {}", errs.join("; ")));
    }

    let schemas = storage.list_schemas().unwrap_or_default();
    let components = storage.list_components().unwrap_or_default();
    if let Some(schema) = schemas.iter().find(|s| s.id == entry.collection) {
        let all_entries = storage.list_entries().unwrap_or_default();
        if let Err(errs) = validate_entry_against_schema_with_components(
            &entry,
            schema,
            &all_entries,
            &components,
        ) {
            return tool_err(format!("Schema validation failed for '{}': {}", schema.id, errs.join("; ")));
        }
    }

    let rev_id = match storage.put_entry(&entry) {
        Ok(r) => r,
        Err(e) => return tool_err(format!("Failed saving entry: {e}")),
    };

    log_audit(
        storage,
        identity,
        "mcp:upsert_page",
        &entry.slug,
        &format!("rev={rev_id} status={:?} blocks={}", entry.status, entry.blocks.len()),
    );

    let event = if entry.status == EntryStatus::Published && is_new {
        "entry.published"
    } else {
        "entry.updated"
    };
    dispatch_webhooks_async(
        Arc::clone(storage),
        event,
        json!({ "slug": entry.slug, "status": entry.status, "source": "mcp" }),
    );

    let theme = storage.get_theme().unwrap_or_default();
    let layout = storage.get_site_layout().unwrap_or_default();
    let integrations = storage.get_integrations().unwrap_or_default();
    let shell = storage.get_custom_theme_shell().unwrap_or_default();
    let all_entries = storage.list_entries().unwrap_or_default();
    let custom_tpls = storage.list_page_templates().unwrap_or_default();
    let eff = resolve_effective_template(&entry, &schemas, &custom_tpls);
    let html = render_document_html_with_template(
        &cfg.site_url,
        &cfg.site_name,
        &entry,
        &theme,
        &layout,
        &integrations,
        &all_entries,
        &shell,
        &eff,
    );
    let audit = audit_entry(&entry, &html);

    tool_ok(json!({
        "ok": true,
        "created": is_new,
        "rev_id": rev_id,
        "slug": entry.slug,
        "status": entry.status,
        "effective_template_id": eff.id,
        "seo_score": audit.score,
        "seo_issues": audit.issues
    }))
}

fn exec_set_page_status(
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
    args: &Value,
) -> Value {
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let Some(raw_status) = args.get("status").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: status");
    };
    let slug = normalize_slug(raw_slug);
    let (status, rev_stage) = match parse_status(raw_status) {
        Ok(v) => v,
        Err(msg) => return tool_err(msg),
    };
    if is_author_session(identity) && status == EntryStatus::Published {
        return tool_err("Forbidden: Author role cannot publish directly; use 'draft' or 'in_review'.");
    }

    let mut entry = match storage.get_entry_by_slug(&slug) {
        Ok(Some(e)) => e,
        Ok(None) => return tool_err(format!("Page not found: '{slug}'")),
        Err(e) => return tool_err(format!("Storage error: {e}")),
    };
    if is_author_session(identity) {
        if entry.status == EntryStatus::Published {
            return tool_err("Forbidden: Author role cannot unpublish or archive an already-published page.");
        }
        let wants_pub_sched = args
            .get("publish_at")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let wants_unpub_sched = args
            .get("unpublish_at")
            .and_then(|v| v.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if wants_pub_sched || wants_unpub_sched {
            return tool_err("Forbidden: Author role cannot schedule publish_at or unpublish_at.");
        }
    }
    let now = now_iso_utc();
    entry.status = status;
    entry.review_stage = rev_stage;
    if let Some(note) = args.get("review_note") {
        entry.review_note = note.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(pub_at) = args.get("publish_at") {
        entry.publish_at = pub_at.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if let Some(unpub_at) = args.get("unpublish_at") {
        entry.unpublish_at = unpub_at.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }
    if entry.status == EntryStatus::Published {
        entry.published_at = now.clone();
    }
    entry.updated_at = now;

    let rev_id = match storage.put_entry(&entry) {
        Ok(r) => r,
        Err(e) => return tool_err(format!("Failed updating status: {e}")),
    };
    log_audit(
        storage,
        identity,
        "mcp:set_page_status",
        &entry.slug,
        &format!("status={raw_status} rev={rev_id}"),
    );
    let event = if entry.status == EntryStatus::Published {
        "entry.published"
    } else {
        "entry.updated"
    };
    dispatch_webhooks_async(
        Arc::clone(storage),
        event,
        json!({ "slug": entry.slug, "status": entry.status, "source": "mcp" }),
    );
    tool_ok(json!({
        "ok": true,
        "slug": entry.slug,
        "status": entry.status,
        "review_stage": entry.review_stage,
        "rev_id": rev_id
    }))
}

fn exec_delete_page(storage: &CmsStorage, identity: &AuthIdentity, args: &Value) -> Value {
    if is_author_session(identity) {
        return tool_err("Forbidden: Author role cannot delete pages.");
    }
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let slug = normalize_slug(raw_slug);
    if slug == "/" {
        return tool_err("Refused: cannot delete the homepage ('/') via MCP.");
    }
    match storage.delete_entry(&slug) {
        Ok(true) => {
            log_audit(storage, identity, "mcp:delete_page", &slug, "deleted");
            tool_ok(json!({ "ok": true, "deleted": slug }))
        }
        Ok(false) => tool_err(format!("Page not found: '{slug}'")),
        Err(e) => tool_err(format!("Delete failed: {e}")),
    }
}

fn exec_list_revisions(storage: &CmsStorage, args: &Value) -> Value {
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let slug = normalize_slug(raw_slug);
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20).clamp(1, 100) as usize;
    match storage.list_revisions(Some(&slug)) {
        Ok(revs) => {
            let items: Vec<Value> = revs
                .into_iter()
                .take(limit)
                .map(|r| {
                    json!({
                        "rev_id": r.rev_id,
                        "slug": r.slug,
                        "saved_at_epoch_sec": r.saved_at_epoch_sec,
                        "title": r.entry.seo.title,
                        "status": r.entry.status,
                        "block_count": r.entry.blocks.len()
                    })
                })
                .collect();
            tool_ok(json!({ "slug": slug, "count": items.len(), "revisions": items }))
        }
        Err(e) => tool_err(format!("Failed listing revisions: {e}")),
    }
}

fn exec_restore_revision(storage: &CmsStorage, identity: &AuthIdentity, args: &Value) -> Value {
    if is_author_session(identity) {
        return tool_err("Forbidden: Author role cannot restore revisions.");
    }
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let Some(rev_id) = args.get("rev_id").and_then(|v| v.as_u64()) else {
        return tool_err("Missing required integer argument: rev_id");
    };
    let slug = normalize_slug(raw_slug);
    let revs = match storage.list_revisions(Some(&slug)) {
        Ok(r) => r,
        Err(e) => return tool_err(format!("Failed listing revisions: {e}")),
    };
    if !revs.iter().any(|r| r.rev_id == rev_id) {
        return tool_err(format!("Revision {rev_id} not found for slug '{slug}'."));
    }
    match storage.restore_revision(rev_id) {
        Ok(Some(entry)) => {
            log_audit(
                storage,
                identity,
                "mcp:restore_revision",
                &entry.slug,
                &format!("restored_rev={rev_id}"),
            );
            tool_ok(json!({
                "ok": true,
                "slug": entry.slug,
                "restored_rev_id": rev_id,
                "title": entry.seo.title,
                "status": entry.status
            }))
        }
        Ok(None) => tool_err(format!("Revision {rev_id} could not be restored.")),
        Err(e) => tool_err(format!("Restore failed: {e}")),
    }
}

fn exec_audit_page_seo(cfg: &CmsConfig, storage: &CmsStorage, args: &Value) -> Value {
    let Some(raw_slug) = args.get("slug").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: slug");
    };
    let slug = normalize_slug(raw_slug);
    let entry = match storage.get_entry_by_slug(&slug) {
        Ok(Some(e)) => e,
        Ok(None) => return tool_err(format!("Page not found: '{slug}'")),
        Err(e) => return tool_err(format!("Storage error: {e}")),
    };
    let theme = storage.get_theme().unwrap_or_default();
    let layout = storage.get_site_layout().unwrap_or_default();
    let integrations = storage.get_integrations().unwrap_or_default();
    let shell = storage.get_custom_theme_shell().unwrap_or_default();
    let all_entries = storage.list_entries().unwrap_or_default();
    let schemas = storage.list_schemas().unwrap_or_default();
    let custom_tpls = storage.list_page_templates().unwrap_or_default();
    let eff = resolve_effective_template(&entry, &schemas, &custom_tpls);
    let html = render_document_html_with_template(
        &cfg.site_url,
        &cfg.site_name,
        &entry,
        &theme,
        &layout,
        &integrations,
        &all_entries,
        &shell,
        &eff,
    );
    let audit = audit_entry(&entry, &html);
    tool_ok(json!({
        "slug": entry.slug,
        "effective_template_id": eff.id,
        "effective_archetype": eff.archetype.as_str(),
        "audit": audit
    }))
}

fn exec_get_site_health(cfg: &CmsConfig, storage: &CmsStorage) -> Value {
    let theme = storage.get_theme().unwrap_or_default();
    let layout = storage.get_site_layout().unwrap_or_default();
    let entries = storage.list_entries().unwrap_or_default();
    let schemas = storage.list_schemas().unwrap_or_default();
    let custom_tpls = storage.list_page_templates().unwrap_or_default();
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
    let report = analyze_site_health_with_templates(
        &cfg.site_url,
        &cfg.site_name,
        &entries,
        &redirects,
        &theme,
        &layout,
        &schemas,
        &custom_tpls,
    );
    tool_ok(serde_json::to_value(report).unwrap_or_else(|_| json!({})))
}

fn exec_get_crawler_pulse(cfg: &CmsConfig, storage: &CmsStorage) -> Value {
    let events = storage.list_crawl_events(10_000).unwrap_or_default();
    let published_slugs: Vec<String> = storage
        .list_entries()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.status == EntryStatus::Published)
        .map(|e| e.slug)
        .collect();
    let pulse = crate::crawler_pulse::build_crawler_pulse_with_diagnostics(
        &events,
        &published_slugs,
        crate::server::current_crawler_diagnostics(cfg),
    );
    tool_ok(serde_json::to_value(pulse).unwrap_or_else(|_| json!({})))
}

fn exec_list_redirects(storage: &CmsStorage) -> Value {
    match storage.list_redirects() {
        Ok(list) => tool_ok(json!({ "count": list.len(), "redirects": list })),
        Err(e) => tool_err(format!("Failed listing redirects: {e}")),
    }
}

fn exec_upsert_redirect(storage: &CmsStorage, identity: &AuthIdentity, args: &Value) -> Value {
    let Some(from_raw) = args.get("from_path").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: from_path");
    };
    let Some(to_raw) = args.get("to_path").and_then(|v| v.as_str()) else {
        return tool_err("Missing required argument: to_path");
    };
    let code = args.get("status_code").and_then(|v| v.as_u64()).unwrap_or(301) as u16;
    if code != 301 && code != 302 {
        return tool_err("Invalid status_code: must be 301 or 302.");
    }
    let from_path = normalize_slug(from_raw);
    let to_path = if to_raw.trim().starts_with("http://") || to_raw.trim().starts_with("https://") {
        to_raw.trim().to_string()
    } else {
        normalize_slug(to_raw)
    };
    if from_path == to_path {
        return tool_err("Refused: self-redirect loop detected.");
    }
    let rule = RedirectRule {
        from_path: from_path.clone(),
        to_path: to_path.clone(),
        status_code: code,
    };
    match storage.put_redirect(&rule) {
        Ok(()) => {
            log_audit(
                storage,
                identity,
                "mcp:upsert_redirect",
                &from_path,
                &format!("-> {to_path} ({code})"),
            );
            tool_ok(json!({ "ok": true, "redirect": rule }))
        }
        Err(e) => tool_err(format!("Failed saving redirect: {e}")),
    }
}

fn exec_list_page_templates(storage: &CmsStorage) -> Value {
    let builtins = list_builtin_page_templates();
    let custom = storage.list_page_templates().unwrap_or_default();
    tool_ok(json!({
        "builtin_count": builtins.len(),
        "custom_count": custom.len(),
        "builtin": builtins,
        "custom": custom
    }))
}

fn exec_upsert_page_template(storage: &CmsStorage, identity: &AuthIdentity, args: &Value) -> Value {
    let Some(tpl_val) = args.get("template") else {
        return tool_err("Missing required argument: template");
    };
    let tpl: PageTemplate = match serde_json::from_value(tpl_val.clone()) {
        Ok(t) => t,
        Err(e) => return tool_err(format!("Invalid PageTemplate JSON: {e}")),
    };
    if is_builtin_page_template_id(&tpl.id) {
        return tool_err(format!(
            "Refused: '{}' is a built-in layout ID and cannot be overwritten. Use a new custom ID.",
            tpl.id
        ));
    }
    if let Err(errs) = validate_page_template(&tpl) {
        return tool_err(format!("PageTemplate validation failed: {}", errs.join("; ")));
    }
    match storage.put_page_template(&tpl) {
        Ok(()) => {
            log_audit(
                storage,
                identity,
                "mcp:upsert_page_template",
                &tpl.id,
                &format!("archetype={}", tpl.archetype.as_str()),
            );
            tool_ok(json!({ "ok": true, "template": tpl }))
        }
        Err(e) => tool_err(format!("Failed saving PageTemplate: {e}")),
    }
}

fn exec_list_schemas(storage: &CmsStorage) -> Value {
    match storage.list_schemas() {
        Ok(list) => tool_ok(json!({ "count": list.len(), "schemas": list })),
        Err(e) => tool_err(format!("Failed listing schemas: {e}")),
    }
}

fn exec_preview_migration(cfg: &CmsConfig, storage: &CmsStorage, args: &Value) -> Value {
    let req: crate::migrate::runner::MigrationRequest = match serde_json::from_value(args.clone()) {
        Ok(r) => r,
        Err(e) => return tool_err(format!("Invalid migration arguments: {e}")),
    };
    match crate::migrate::runner::run_migration_preview(&req, cfg, storage) {
        Ok(resp) => tool_ok(json!({
            "preview": resp.preview,
            "skipped_items": resp.skipped_items,
            "detected_headers": resp.detected_headers,
            "effective_mapping": resp.effective_mapping
        })),
        Err(e) => tool_err(e),
    }
}

fn exec_commit_migration(
    cfg: &CmsConfig,
    storage: &Arc<CmsStorage>,
    identity: &AuthIdentity,
    args: &Value,
) -> Value {
    let req: crate::migrate::runner::MigrationRequest = match serde_json::from_value(args.clone()) {
        Ok(r) => r,
        Err(e) => return tool_err(format!("Invalid migration arguments: {e}")),
    };
    let actor = match identity {
        AuthIdentity::AdminSession(u) => format!("mcp:{}", u.email),
        AuthIdentity::ScopedToken(t) => format!("mcp:token:{}", t.name),
        AuthIdentity::EnvMasterToken => "mcp:master_token".to_string(),
        _ => "mcp:admin".to_string(),
    };
    match crate::migrate::runner::run_migration_commit(&req, cfg, storage, &actor) {
        Ok(report) => {
            log_audit(
                storage,
                identity,
                "mcp:commit_migration",
                &report.snapshot_id,
                &format!(
                    "source={:?}, created={}, overwritten={}, renamed={}, redirects={}",
                    report.source,
                    report.created,
                    report.overwritten,
                    report.renamed,
                    report.redirects_created
                ),
            );
            tool_ok(json!({ "report": report }))
        }
        Err(e) => tool_err(e),
    }
}

fn exec_ai_grammar_or_rewrite(cfg: &CmsConfig, args: &Value) -> Value {
    let Some(_guard) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
        return tool_err("Writing assistant is currently busy. Please retry shortly.");
    };
    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("grammar");
    let text = match args.get("text").and_then(|v| v.as_str()) {
        Some(t) if !t.trim().is_empty() => t,
        _ => return tool_err("Missing required non-empty argument: text"),
    };
    let res = if mode == "rewrite" {
        let tone = args.get("tone").and_then(|v| v.as_str()).unwrap_or("clear");
        let payload = json!({ "text": text, "mode": tone }).to_string();
        ai::run_rewrite(cfg, payload.as_bytes())
    } else {
        let payload = json!({ "text": text }).to_string();
        ai::run_grammar_check(cfg, payload.as_bytes())
    };
    match res {
        Ok(v) => tool_ok(v),
        Err(e) => tool_err(e.message()),
    }
}

fn exec_ai_originality_check(cfg: &CmsConfig, args: &Value) -> Value {
    let Some(_guard) = AiSlotGuard::try_acquire(cfg.ai_max_concurrent) else {
        return tool_err("Originality check is currently busy. Please retry shortly.");
    };
    let text = match args.get("text").and_then(|v| v.as_str()) {
        Some(t) if !t.trim().is_empty() => t,
        _ => return tool_err("Missing required non-empty argument: text"),
    };
    let payload = json!({ "text": text }).to_string();
    match ai::run_ai_detect(cfg, payload.as_bytes()) {
        Ok(v) => tool_ok(v),
        Err(e) => tool_err(e.message()),
    }
}

fn slug_to_resource_uri(slug: &str) -> String {
    if slug == "/" {
        "zeeml://pages/home.md".to_string()
    } else {
        format!("zeeml://pages/{}.md", slug.trim_matches('/'))
    }
}

fn resource_uri_to_slug(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("zeeml://pages/")?;
    let stem = rest.strip_suffix(".md")?;
    if stem == "home" || stem == "index" || stem.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", stem.trim_matches('/')))
    }
}

fn handle_resources_list(
    id: &Value,
    _cfg: &CmsConfig,
    storage: &CmsStorage,
    identity: &AuthIdentity,
) -> Value {
    if !identity_allows_mcp(identity, "entries:read") {
        return jsonrpc_error(
            id.clone(),
            -32001,
            "Forbidden: token/role lacks 'entries:read' permission for resources/list",
        );
    }
    let mut resources = vec![
        json!({
            "uri": "zeeml://site/overview",
            "name": "Site Overview",
            "description": "High-level site metadata, entry counts by status, collections, templates, and sidecar status.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "zeeml://templates/builtin",
            "name": "Built-In Layout Archetypes",
            "description": "All 6 built-in ZeeML CMS per-page layout archetypes.",
            "mimeType": "application/json"
        }),
    ];
    if let Ok(entries) = storage.list_entries() {
        for e in entries.into_iter().take(100) {
            resources.push(json!({
                "uri": slug_to_resource_uri(&e.slug),
                "name": e.seo.title,
                "description": format!("Markdown twin for {}", e.slug),
                "mimeType": "text/markdown"
            }));
        }
    }
    jsonrpc_ok(id.clone(), json!({ "resources": resources }))
}

fn handle_resource_templates_list(id: &Value, identity: &AuthIdentity) -> Value {
    if !identity_allows_mcp(identity, "entries:read") {
        return jsonrpc_error(
            id.clone(),
            -32001,
            "Forbidden: token/role lacks 'entries:read' permission",
        );
    }
    jsonrpc_ok(
        id.clone(),
        json!({
            "resourceTemplates": [{
                "uriTemplate": "zeeml://pages/{slug}.md",
                "name": "Page Markdown Twin",
                "description": "Clean Markdown representation of any ZeeML CMS page (use 'home' for '/').",
                "mimeType": "text/markdown"
            }]
        }),
    )
}

fn handle_resources_read(
    id: &Value,
    params: &Value,
    cfg: &CmsConfig,
    storage: &CmsStorage,
    identity: &AuthIdentity,
) -> Value {
    if !identity_allows_mcp(identity, "entries:read") {
        return jsonrpc_error(
            id.clone(),
            -32001,
            "Forbidden: token/role lacks 'entries:read' permission for resources/read",
        );
    }
    let Some(uri) = params.get("uri").and_then(|v| v.as_str()) else {
        return jsonrpc_error(id.clone(), -32602, "Invalid params: missing uri");
    };

    if uri == "zeeml://site/overview" {
        let entries = storage.list_entries().unwrap_or_default();
        let (mut draft, mut published, mut archived) = (0usize, 0usize, 0usize);
        let mut collections = std::collections::BTreeSet::new();
        for e in &entries {
            collections.insert(e.collection.clone());
            match e.status {
                EntryStatus::Draft => draft += 1,
                EntryStatus::Published => published += 1,
                EntryStatus::Archived => archived += 1,
            }
        }
        let custom_tpls: Vec<String> = storage
            .list_page_templates()
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.id)
            .collect();
        let builtin_tpls: Vec<String> = list_builtin_page_templates()
            .into_iter()
            .map(|t| t.id)
            .collect();
        let text = serde_json::to_string_pretty(&json!({
            "site_name": cfg.site_name,
            "site_url": cfg.site_url,
            "cms_version": env!("CARGO_PKG_VERSION"),
            "counts": {
                "total": entries.len(),
                "draft": draft,
                "published": published,
                "archived": archived
            },
            "collections": collections,
            "builtin_templates": builtin_tpls,
            "custom_templates": custom_tpls,
            "writing_assistant_configured": cfg.ai_sidecar_url.is_some(),
            "audio_narration_configured": cfg.tts_sidecar_url.is_some()
        }))
        .unwrap_or_default();
        return jsonrpc_ok(
            id.clone(),
            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }),
        );
    }

    if uri == "zeeml://templates/builtin" {
        let text = serde_json::to_string_pretty(&list_builtin_page_templates()).unwrap_or_default();
        return jsonrpc_ok(
            id.clone(),
            json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }),
        );
    }

    if let Some(slug) = resource_uri_to_slug(uri) {
        return match storage.get_entry_by_slug(&slug) {
            Ok(Some(entry)) => {
                let md = render_entry_markdown(&entry);
                jsonrpc_ok(
                    id.clone(),
                    json!({ "contents": [{ "uri": uri, "mimeType": "text/markdown", "text": md }] }),
                )
            }
            Ok(None) => jsonrpc_error(id.clone(), -32002, &format!("Resource not found: {uri}")),
            Err(e) => jsonrpc_error(id.clone(), -32603, &format!("Storage error: {e}")),
        };
    }

    jsonrpc_error(id.clone(), -32002, &format!("Unknown resource URI: {uri}"))
}

// =========================================================================
// Stdio MCP Bridge (`zeeml-cms mcp [--url ...] [--token ...] | --direct`)
// =========================================================================

pub fn run_stdio_mcp(args: &[String], cfg: &CmsConfig) -> Result<(), String> {
    let mut direct = false;
    let mut url: Option<String> = std::env::var("ZEEML_CMS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut token: Option<String> = std::env::var("ZEEML_CMS_TOKEN")
        .ok()
        .or_else(|| std::env::var("ZEEML_CMS_API_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--direct" => direct = true,
            "--url" => {
                i += 1;
                if i < args.len() {
                    url = Some(args[i].clone());
                } else {
                    return Err("Missing value after --url".to_string());
                }
            }
            "--token" => {
                i += 1;
                if i < args.len() {
                    token = Some(args[i].clone());
                } else {
                    return Err("Missing value after --token".to_string());
                }
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: zeeml-cms mcp [--url http://127.0.0.1:5090] [--token <api_key>] | --direct"
                );
                return Ok(());
            }
            other => return Err(format!("Unknown flag for mcp: '{other}'")),
        }
        i += 1;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    if direct {
        let store = Arc::new(CmsStorage::open(&cfg.data_dir)?);
        let identity = AuthIdentity::EnvMasterToken;
        for line_res in stdin.lock().lines() {
            let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = handle_jsonrpc_bytes(trimmed.as_bytes(), cfg, &store, &identity) {
                writeln!(out_lock, "{resp}").map_err(|e| format!("stdout write error: {e}"))?;
                out_lock.flush().map_err(|e| format!("stdout flush error: {e}"))?;
            }
        }
        return Ok(());
    }

    let base_url = url.unwrap_or_else(|| format!("http://{}:{}", cfg.host, cfg.port));
    let mcp_url = if base_url.trim_end_matches('/').ends_with("/mcp") {
        base_url.trim().to_string()
    } else {
        format!("{}/mcp", base_url.trim_end_matches('/'))
    };

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match http_post_mcp(&mcp_url, token.as_deref(), trimmed.as_bytes(), cfg.ai_timeout_secs + 10)
        {
            Ok((status, resp_body)) => {
                if status == 202 || resp_body.is_empty() {
                    continue;
                }
                let text = String::from_utf8_lossy(&resp_body);
                if status >= 400 && serde_json::from_str::<Value>(&text).is_err() {
                    let req_id = serde_json::from_str::<Value>(trimmed)
                        .ok()
                        .and_then(|v| v.get("id").cloned())
                        .unwrap_or(Value::Null);
                    let err_json =
                        jsonrpc_error(req_id, -32000, &format!("HTTP {status}: {}", text.trim()));
                    writeln!(out_lock, "{err_json}")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                } else {
                    writeln!(out_lock, "{}", text.trim())
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                out_lock.flush().map_err(|e| format!("stdout flush error: {e}"))?;
            }
            Err(e) => {
                let req_id = serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|v| v.get("id").cloned())
                    .unwrap_or(Value::Null);
                let err_json = jsonrpc_error(req_id, -32000, &format!("MCP proxy error: {e}"));
                writeln!(out_lock, "{err_json}")
                    .map_err(|e| format!("stdout write error: {e}"))?;
                out_lock.flush().map_err(|e| format!("stdout flush error: {e}"))?;
            }
        }
    }
    Ok(())
}

struct ParsedMcpUrl {
    is_https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_mcp_url(raw: &str) -> Result<ParsedMcpUrl, String> {
    let parsed = parse_http_url(raw, false)?;
    let path = if parsed.path_and_query == "/" && !raw.trim().ends_with('/') {
        "/mcp".to_string()
    } else {
        parsed.path_and_query
    };
    Ok(ParsedMcpUrl {
        is_https: parsed.is_https,
        host: parsed.host,
        port: parsed.port,
        path,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    decode_chunked_body_bounded(input, max_bytes)
}

fn read_http_resp<R: Read>(mut stream: R) -> Result<(u16, Vec<u8>), String> {
    let max_total = MAX_HTTP_PROXY_BODY + MAX_HTTP_PROXY_HEADERS;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_total {
                    return Err("MCP response exceeded maximum allowed size".to_string());
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = find_header_end(&buf) {
                        header_end = Some(pos);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().ok();
                                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                    } else if buf.len() > MAX_HTTP_PROXY_HEADERS {
                        return Err("MCP response headers too large".to_string());
                    }
                }
                if let (Some(pos), Some(cl)) = (header_end, content_len) {
                    if buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err("Timed out waiting for ZeeML CMS /mcp response".to_string());
            }
            Err(e) => return Err(format!("Socket read error: {e}")),
        }
    }

    let Some(hdr_pos) = header_end else {
        return Err("Empty or invalid HTTP response from ZeeML CMS".to_string());
    };
    let status_line = String::from_utf8_lossy(&buf[..hdr_pos])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = &buf[hdr_pos + 4..];
    let body = if is_chunked {
        decode_chunked(raw_body, MAX_HTTP_PROXY_BODY)?
    } else if let Some(cl) = content_len {
        raw_body[..cl.min(raw_body.len())].to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn http_post_mcp(
    url: &str,
    token: Option<&str>,
    body: &[u8],
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>), String> {
    let parsed = parse_mcp_url(url)?;
    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|_| format!("Could not resolve host '{}'", parsed.host))?
        .collect();
    let addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("Host '{}' resolved to no addresses", parsed.host))?;

    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("Could not connect to {addr}: {e}"))?;
    let rw = Duration::from_secs(timeout_secs.max(5));
    let _ = tcp.set_read_timeout(Some(rw));
    let _ = tcp.set_write_timeout(Some(rw));

    let host_hdr = if (parsed.is_https && parsed.port == 443)
        || (!parsed.is_https && parsed.port == 80)
    {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: zeeml-cms-mcp/{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        parsed.path,
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    if let Some(tok) = token {
        let clean = tok.trim();
        if !clean.is_empty() && !clean.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            req.push_str(&format!("Authorization: Bearer {clean}\r\n"));
        }
    }
    req.push_str("\r\n");

    if parsed.is_https {
        let mut tls = connect_tls(tcp, &parsed.host)
            .map_err(|_| "TLS handshake init failed".to_string())?;
        tls.write_all(req.as_bytes())
            .and_then(|_| tls.write_all(body))
            .and_then(|_| tls.flush())
            .map_err(|e| format!("TLS write failed: {e}"))?;
        read_http_resp(tls)
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .and_then(|_| tcp.write_all(body))
            .and_then(|_| tcp.flush())
            .map_err(|e| format!("TCP write failed: {e}"))?;
        read_http_resp(tcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{ApiToken, TransferToken};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_env(ai_url: Option<&str>) -> (CmsConfig, Arc<CmsStorage>, std::path::PathBuf) {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let id = CTR.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("zeeml_mcp_test_{}_{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let storage = Arc::new(CmsStorage::open(&dir).expect("open storage"));
        let cfg = CmsConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            is_prod: false,
            site_url: "https://cms.example.com".to_string(),
            site_name: "Test CMS".to_string(),
            data_dir: dir.clone(),
            admin_ui_dir: dir.join("admin_ui"),
            dev_ui_from_disk: false,
            max_concurrent_conns: 16,
            socket_timeout_secs: 5,
            trusted_proxies: Vec::new(),
            api_token: None,
            ai_sidecar_url: ai_url.map(|s| s.to_string()),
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

    fn call(cfg: &CmsConfig, store: &Arc<CmsStorage>, id: &AuthIdentity, payload: Value) -> Option<Value> {
        handle_jsonrpc_bytes(payload.to_string().as_bytes(), cfg, store, id)
            .map(|s| serde_json::from_str(&s).expect("valid json response"))
    }

    #[test]
    fn mcp_initialize_ping_and_notification() {
        let (cfg, store, dir) = make_env(None);
        let id = AuthIdentity::EnvMasterToken;

        let init = call(
            &cfg,
            &store,
            &id,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2024-11-05" } }),
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init["result"]["serverInfo"]["name"], "zeeml-cms");

        let init_default = call(
            &cfg,
            &store,
            &id,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": "2099-01-01" } }),
        )
        .unwrap();
        assert_eq!(init_default["result"]["protocolVersion"], "2025-03-26");

        let notif = call(
            &cfg,
            &store,
            &id,
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        );
        assert!(notif.is_none());

        let ping = call(&cfg, &store, &id, json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" })).unwrap();
        assert_eq!(ping["result"], json!({}));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_tools_list_hides_ai_when_unconfigured() {
        let (cfg_no_ai, store1, dir1) = make_env(None);
        let (cfg_ai, store2, dir2) = make_env(Some("http://127.0.0.1:5999"));
        let id = AuthIdentity::EnvMasterToken;

        let r1 = call(&cfg_no_ai, &store1, &id, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).unwrap();
        let names1: Vec<&str> = r1["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names1.len(), 17);
        assert!(!names1.contains(&"ai_grammar_or_rewrite"));

        let r2 = call(&cfg_ai, &store2, &id, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).unwrap();
        let names2: Vec<&str> = r2["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names2.len(), 19);
        assert!(names2.contains(&"ai_grammar_or_rewrite"));
        assert!(names2.contains(&"ai_originality_check"));

        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn mcp_rbac_and_scoped_tokens_enforced() {
        let (cfg, store, dir) = make_env(None);
        let ro = AuthIdentity::ScopedToken(ApiToken {
            id: "t1".into(),
            name: "ro".into(),
            description: String::new(),
            scope: "read_only".into(),
            permissions: vec![],
            token_hash: String::new(),
            token_prefix: "zml_".into(),
            created_at_epoch_sec: 0,
            expires_at_epoch_sec: None,
            last_used_at_epoch_sec: None,
        });
        let ok_read = call(
            &cfg, &store, &ro,
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "list_pages", "arguments": {} } }),
        ).unwrap();
        assert_eq!(ok_read["result"]["isError"], false);

        let deny_write = call(
            &cfg, &store, &ro,
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "upsert_page", "arguments": { "slug": "/x" } } }),
        ).unwrap();
        assert_eq!(deny_write["error"]["code"], -32001);

        let deny_tpl = call(
            &cfg, &store, &ro,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "upsert_page_template", "arguments": { "template": {} } } }),
        ).unwrap();
        assert_eq!(deny_tpl["error"]["code"], -32001);

        let custom_seo = AuthIdentity::ScopedToken(ApiToken {
            id: "t2".into(),
            name: "seo".into(),
            description: String::new(),
            scope: "custom".into(),
            permissions: vec!["seo:read".into()],
            token_hash: String::new(),
            token_prefix: "zml_".into(),
            created_at_epoch_sec: 0,
            expires_at_epoch_sec: None,
            last_used_at_epoch_sec: None,
        });
        let ok_health = call(
            &cfg, &store, &custom_seo,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "get_site_health", "arguments": {} } }),
        ).unwrap();
        assert_eq!(ok_health["result"]["isError"], false);
        let deny_pages = call(
            &cfg, &store, &custom_seo,
            json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "list_pages", "arguments": {} } }),
        ).unwrap();
        assert_eq!(deny_pages["error"]["code"], -32001);

        let tr = AuthIdentity::TransferToken(TransferToken {
            id: "tr1".into(),
            name: "sync".into(),
            description: String::new(),
            scope: "full".into(),
            token_hash: String::new(),
            token_prefix: "ztr_".into(),
            created_at_epoch_sec: 0,
            expires_at_epoch_sec: None,
            last_used_at_epoch_sec: None,
        });
        let deny_tr = call(&cfg, &store, &tr, json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" })).unwrap();
        assert_eq!(deny_tr["error"]["code"], -32001);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_authoring_seo_revisions_templates_redirects_and_resources() {
        let (cfg, store, dir) = make_env(None);
        let id = AuthIdentity::EnvMasterToken;

        // 1. Upsert page with docs-toc layout
        let up = call(
            &cfg, &store, &id,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "upsert_page",
                    "arguments": {
                        "slug": "/guides/mcp-guide",
                        "title": "Connecting AI Agents with ZeeML CMS MCP Server",
                        "description": "Learn how to connect Claude Code, Cursor, and Antigravity to your self-hosted ZeeML CMS using Streamable HTTP or the local stdio bridge.",
                        "collection": "guides",
                        "status": "published",
                        "template_id": "docs-toc",
                        "blocks": [
                            { "type": "rich_text", "heading": "Quick Setup", "heading_level": 2, "paragraphs": ["Run zeeml-cms start and point your MCP client to /mcp."] }
                        ]
                    }
                }
            }),
        ).unwrap();
        assert_eq!(up["result"]["isError"], false);
        assert_eq!(up["result"]["structuredContent"]["effective_template_id"], "docs-toc");
        let rev1 = up["result"]["structuredContent"]["rev_id"].as_u64().unwrap();

        // 2. Update page then restore revision
        let up2 = call(
            &cfg, &store, &id,
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "upsert_page", "arguments": { "slug": "/guides/mcp-guide", "title": "Updated MCP Guide Title For Verification Test" } }
            }),
        ).unwrap();
        assert_eq!(up2["result"]["isError"], false);

        let revs = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "list_revisions", "arguments": { "slug": "/guides/mcp-guide" } } }),
        ).unwrap();
        assert!(revs["result"]["structuredContent"]["count"].as_u64().unwrap() >= 2);

        let rest = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "restore_revision", "arguments": { "slug": "/guides/mcp-guide", "rev_id": rev1 } } }),
        ).unwrap();
        assert_eq!(rest["result"]["isError"], false);
        assert_eq!(rest["result"]["structuredContent"]["title"], "Connecting AI Agents with ZeeML CMS MCP Server");

        // 3. SEO audit + Site Health
        let seo = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "audit_page_seo", "arguments": { "slug": "/guides/mcp-guide" } } }),
        ).unwrap();
        assert_eq!(seo["result"]["isError"], false);
        assert!(seo["result"]["structuredContent"]["audit"]["score"].as_u64().unwrap() >= 80);

        let health = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "get_site_health", "arguments": {} } }),
        ).unwrap();
        assert_eq!(health["result"]["isError"], false);

        // 4. Reject overwriting built-in template, allow custom template
        let bad_tpl = call(
            &cfg, &store, &id,
            json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": "upsert_page_template", "arguments": { "template": { "id": "editorial", "name": "Bad", "archetype": "editorial" } } }
            }),
        ).unwrap();
        assert_eq!(bad_tpl["result"]["isError"], true);

        let ok_tpl = call(
            &cfg, &store, &id,
            json!({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": { "name": "upsert_page_template", "arguments": { "template": { "id": "release-note", "name": "Release Note", "archetype": "brief", "description": "Compact release updates" } } }
            }),
        ).unwrap();
        assert_eq!(ok_tpl["result"]["isError"], false);

        // 5. Redirect self-loop blocked, valid redirect saved
        let bad_redir = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "upsert_redirect", "arguments": { "from_path": "/a", "to_path": "/a" } } }),
        ).unwrap();
        assert_eq!(bad_redir["result"]["isError"], true);

        let ok_redir = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "upsert_redirect", "arguments": { "from_path": "/old-guide", "to_path": "/guides/mcp-guide", "status_code": 301 } } }),
        ).unwrap();
        assert_eq!(ok_redir["result"]["isError"], false);

        // 6. Resources list, templates/list, and read
        let rlist = call(&cfg, &store, &id, json!({ "jsonrpc": "2.0", "id": 11, "method": "resources/list" })).unwrap();
        assert!(rlist["result"]["resources"].as_array().unwrap().len() >= 3);

        let rtpls = call(&cfg, &store, &id, json!({ "jsonrpc": "2.0", "id": 12, "method": "resources/templates/list" })).unwrap();
        assert_eq!(rtpls["result"]["resourceTemplates"][0]["uriTemplate"], "zeeml://pages/{slug}.md");

        let ov = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": { "uri": "zeeml://site/overview" } }),
        ).unwrap();
        assert!(ov["result"]["contents"][0]["text"].as_str().unwrap().contains("Test CMS"));

        let md = call(
            &cfg, &store, &id,
            json!({ "jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": { "uri": "zeeml://pages/guides/mcp-guide.md" } }),
        ).unwrap();
        assert!(md["result"]["contents"][0]["text"].as_str().unwrap().contains("Quick Setup"));

        // 7. Audit log recorded MCP writes
        let logs = store.list_audit_logs(20).unwrap();
        assert!(logs.iter().any(|l| l.action == "mcp:upsert_page"));
        assert!(logs.iter().any(|l| l.action == "mcp:restore_revision"));
        assert!(logs.iter().any(|l| l.action == "mcp:upsert_page_template"));
        assert!(logs.iter().any(|l| l.action == "mcp:upsert_redirect"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_http_post_route_auth_and_protocol() {
        let (mut cfg, store, dir) = make_env(None);
        cfg.api_token = Some("secret-mcp-token".to_string());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_c = cfg.clone();
        let store_c = Arc::clone(&store);
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                let _ = crate::server::handle_connection(stream, &cfg_c, Arc::clone(&store_c));
            }
        });

        // 1. Unauthenticated POST /mcp -> 401
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"));

        // 2. GET /mcp -> 405 Method Not Allowed
        let mut s2 = TcpStream::connect(addr).unwrap();
        write!(s2, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 405"));
        assert!(resp2.contains("Allow: POST"));

        // 3. Authenticated proxy call via http_post_mcp
        let (status, bytes) = http_post_mcp(
            &format!("http://{addr}/mcp"),
            Some("secret-mcp-token"),
            br#"{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            10,
        ).unwrap();
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["result"]["serverInfo"]["name"], "zeeml-cms");

        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_preview_and_commit_migration_respects_rbac() {
        let (cfg, storage, dir) = make_env(None);
        let ro_id = AuthIdentity::ScopedToken(ApiToken {
            id: "t-ro".to_string(),
            name: "RO".to_string(),
            description: "read only".to_string(),
            token_hash: String::new(),
            token_prefix: "zcms_ro".to_string(),
            scope: "read_only".to_string(),
            permissions: vec![],
            created_at_epoch_sec: 0,
            expires_at_epoch_sec: None,
            last_used_at_epoch_sec: None,
        });
        let admin_id = AuthIdentity::EnvMasterToken;
        let wxr = "<rss><channel><item><title>MCP Migrated</title><link>https://old.example/2025/mcp-mig/</link><content:encoded><![CDATA[<p>Migrated via MCP tool call cleanly.</p>]]></content:encoded><wp:post_type>post</wp:post_type><wp:status>publish</wp:status><wp:post_name>mcp-mig</wp:post_name></item></channel></rss>";

        let call_prev = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "preview_migration", "arguments": { "source": "wordpress_wxr", "raw_content": wxr } }
        });
        let ro_resp = call(&cfg, &storage, &ro_id, call_prev.clone()).unwrap();
        assert_eq!(ro_resp["error"]["code"], -32001);

        let ok_prev = call(&cfg, &storage, &admin_id, call_prev).unwrap();
        assert_eq!(ok_prev["result"]["isError"], false);
        assert_eq!(ok_prev["result"]["structuredContent"]["preview"]["create_count"], 1);
        assert!(storage.get_entry_by_slug("/mcp-mig").unwrap().is_none());

        let call_commit = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "commit_migration", "arguments": { "source": "wordpress_wxr", "raw_content": wxr } }
        });
        let ok_commit = call(&cfg, &storage, &admin_id, call_commit).unwrap();
        assert_eq!(ok_commit["result"]["isError"], false);
        assert!(ok_commit["result"]["structuredContent"]["report"]["snapshot_id"].as_str().is_some());
        assert!(storage.get_entry_by_slug("/mcp-mig").unwrap().is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
