-- Canonical Document-Oriented Schema Specification (<= 10 Tables)
-- Implemented in Pure-Rust ACID `redb` (cms.redb + cms_crawl.redb) for zero-C-FFI portability,
-- and mirrored 1:1 if SQLite export/sync is enabled.

-- 1. Core CMS Store (cms.redb)
-- Table: entries (key: slug -> JSON ContentEntry { id, collection, slug, status, seo, blocks, published_at, updated_at })
-- Table: revisions (key: entry_id:rev -> JSON ContentEntry snapshot)
-- Table: settings (key: setting_name -> JSON ThemeTokens / SiteConfig)
-- Table: media (key: media_id -> JSON { path, mime, width, height, alt, bytes })
-- Table: redirects (key: from_path -> JSON { to_path, status_code })
-- Table: api_tokens (key: token_sha256 -> JSON { label, scopes, created_at })

-- 2. Zero-Data-Retention Telemetry Store (cms_crawl.redb)
-- Table: crawl_events (key: u64 seq -> JSON { ts_epoch_sec, path, status, bot_family, ip_prefix })
-- Table: audit_issues (key: slug -> JSON AuditReport)
-- Table: link_graph (key: from_slug -> JSON Vec<to_slug>)
-- Table: verified_bot_cache (key: ip_prefix -> JSON { family, verified, expires_at })
