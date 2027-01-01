# Changelog

All notable changes to ZeeML CMS are documented in this file.

## [1.3.3] - 2027-01-01

### Fixed
- **Double-upgrade guard while restart is pending:** When `data/upgrades/pending.json` is active (a newer binary is already swapped on disk waiting for restart), `apply_upgrade()` and `POST /api/v1/system/upgrades/apply` (`409 Conflict`) now block starting another upgrade before a second snapshot can overwrite `zeeml-cms.prev` or hit Windows `.exe.old` file locks. `GET /api/v1/system/upgrades/status` reports `pending_upgrade` + `pending_restart_version` from disk, `POST /api/v1/system/upgrades/preflight` disables auto-apply, `rollback` clears in-memory pending state, and the Admin UI hides pre-flight/apply controls while showing **Restart Server Now**. `pending.json` is now written only after a binary swap succeeds.
- **Automatic cleanup after upgrade activation:** On `zeeml-cms start`, once the running version reaches or exceeds `pending.to_version`, `cleanup_activated_upgrade()` automatically deletes `data/upgrades/pending.json` and prunes obsolete staged binaries under `data/upgrades/staging/` while preserving rollback snapshots under `data/upgrades/snapshots/`.

## [1.3.2] - 2027-01-01

### Fixed
- **Open dev mode admin endpoints:** In non-production mode with no admin users and no `ZEEML_CMS_API_TOKEN`, loopback callers (`127.0.0.1` / `::1`) can now read admin endpoints (`/api/v1/system/upgrades/status`, `/api/v1/users`, `/api/v1/tokens`, `/api/v1/ai/status`, etc.) without silent `401` errors. Non-loopback peers and all authenticated/production modes stay fail-closed.
- **Misleading `v1.1.0` badge on `401`:** Replaced hardcoded `v1.1.0` in `admin_ui/index.html` with `Loading...`, and updated `loadUpgradeStatus()` to display `Authentication Required` (on `401`/`403`) or `Unknown` instead of a stale version.
- **Upgrade restart & `.exe.old` cleanup:** Added `POST /api/v1/system/restart` (graceful connection drain, port/`redb` lock release, and respawn of the swapped binary with `ZEEML_CMS_RESTARTING=1` retry), a persistent Restart Required banner with **Restart Server Now** in **Settings -> Upgrades & Versions**, `pending_restart_version` tracking, `version` in `/api/v1/health`, and automatic cleanup of leftover `.exe.old` / `.old` files on startup.
- **CLI `--version` / `--help` & CSP Google Fonts:** Added `--version` / `-V` and `--help` / `-h` flags to `zeeml-cms`, and allowed `https://fonts.googleapis.com` (`style-src`) and `https://fonts.gstatic.com` (`font-src`) in `/admin` CSP so Google Fonts previews load with zero console errors.

## [1.3.1] - 2026-12-30

### Fixed
- `render_llms_txt()` now emits `index.md` for trailing-slash slugs (`/blog/post/` -> `/blog/post/index.md`) instead of `/.md` when exporting with `--trailing-slash`.
- `render_inline_markdown_with_site()` skips `target="_blank" rel="noopener noreferrer"` on same-origin absolute links matching `site_url` while keeping external links opening in a new tab.
- Markdown migration (`md_to_blocks.rs`) now decodes HTML entities (such as `&amp;`) in headings and prose outside inline backtick spans and fenced code blocks to prevent double-escaping (`&amp;amp;`).
- Static export `.htaccess` includes `RewriteRule ^llms-txt$ /llms.txt [R=301,L]` by default unless overridden by a user redirect rule.
- Updated `scripts/build_signed_manifest.mjs` release manifest highlights to match `v1.3.x`.
- Fixed UTF-8 byte-boundary slicing panics in `html_to_blocks::strip_wp_shortcodes()` and `wxr::strip_doctype_declarations()` when multi-byte UTF-8 characters (such as `₹` or `—`) cross prefix boundaries.
- Fixed `zeeml-cms check` CLI to load persisted `SiteLayout`, `ThemeTokens`, `CustomThemeShell`, `SiteIntegrations`, schemas, and `PageTemplate`s from `redb` so nav/footer-linked pages match `/api/v1/seo/site-health` with zero false orphan reports.

## [1.3.0] - 2026-12-30

### Added
- **Zero-SEO-Loss 5-Source Migration Engine:** Import from WordPress WXR XML or live WP REST API, Ghost JSON, Markdown/MDX folders (Hugo, Jekyll, Astro), CSV/JSON (Webflow, Strapi), and `sitemap.xml` crawlers via CLI (`zeeml-cms migrate`), Admin UI (**Migrate Site**), or MCP (`preview_migration`, `commit_migration`). Includes dry-run previews, automatic `301` redirect preservation, SSRF-safe media localization, atomic pre-migration snapshots, and 1-click rollback.
- **Static Site Exporter (`zeeml-cms export`):** Export published HTML pages, Markdown twins (plus `<slug>/index.md` with `--trailing-slash`), `robots.txt`, `sitemap.xml`, `rss.xml`, `llms.txt`, `llms-full.txt`, optional IndexNow key file, streaming media assets, Apache `.htaccess`, and Cloudflare Pages / Netlify `_redirects` for zero-VPS shared hosting.
- **Native Zero-JS `ContactForm` Block:** 16th typed block variant rendering semantic `<form method="POST">` with accessible labels, hidden `_hp` honeypot, optional external `action_url` for static-exported sites, and dual JSON + `application/x-www-form-urlencoded` handling on `POST /api/v1/forms/submit` (`303 See Other` with `Cache-Control: no-store` confirmation banner).
- **Trailing-Slash Auto-`301` & `/llms-full.txt`:** Automatic `301` redirects from `/slug/` to `/slug`, `/slug/index.md` to `/slug.md`, and `/llms-txt` to `/llms.txt` (explicit redirect rules always take precedence). Added full Markdown corpus endpoint at `GET /llms-full.txt`.
- **Editable `/robots.txt` & AI Crawler Preset:** Added `SiteLayout.custom_robots_txt` (`<= 16 KB`, control-byte validated) with a one-click AI crawler preset (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`) in Admin Studio.
- **`64 KB` Custom CSS & Per-Entry `extra_json_ld`:** Raised `custom_css` and `scoped_css` limits from `16 KB` to `64 KB` (keeping all CSS sanitizers intact) and added validated `SeoMeta.extra_json_ld` merged directly into the single JSON-LD `@graph`.
- **API Ergonomics:** `POST /api/v1/entries` auto-fills server-managed `id`, timestamps, and `canonical_path`. `DELETE /api/v1/redirects` accepts both `from` and `from_path`. `PublicApiPolicy` accepts `theme_read` as an alias for `theme_layout_read`.

### Security & Reliability
- Invalid or revoked `Authorization` headers now fail closed with `401 Unauthorized` on non-public-auth `/api/v1/*` routes instead of falling back to anonymous access.
- Strict HTTP request framing rejects duplicate/conflicting `Content-Length` and `CL+TE` (`400`) and unsupported `Transfer-Encoding` (`501`), adds short header-read timeouts, and emits hardened security headers on `/admin`, JSON APIs, `/mcp`, and non-media `/media/*` downloads.
- Added per-IP rate limiting (`10 req/60s` returning `429`) and open-redirect sanitization on `POST /api/v1/forms/submit`.
- Role changes, user deletions, and password changes immediately revoke affected sessions, with an hourly expired-session sweep.
- First-run production setup opens **Create Super Admin Account** directly; `noindex` entries are excluded from `/sitemap.xml` and `/llms.txt`; hero-free `Standard`/`Landing` pages emit a single semantic `<h1>`; inline unsafe Markdown image URLs are stripped; entry slug/SEO field bounds enforced.

## [1.2.1] - 2026-12-30

### Fixed
- `POST /api/v1/entries` auto-fills server-managed `id`, `published_at`, `updated_at`, and `canonical_path` fields when omitted.
- Updated `SECURITY.md` supported version table for `1.2.x`.

## [1.2.0] - 2026-12-30

### Added
- Pure-Rust local access log tailer (`ZEEML_CMS_ACCESS_LOG`) with cursor persistence and `logrotate` recovery.
- Guided **Connect Live Server** wizard with least-privilege `seo:ingest` tokens, Cloudflare Worker forwarder, and Next.js/Express snippets.
- Daily official IPv4/IPv6 crawler CIDR allowlist sync and `get_crawler_pulse` MCP tool.

## [1.1.0] - 2026-12-28

### Added
- Built-in Model Context Protocol server (`POST /mcp` Streamable HTTP and `zeeml-cms mcp` stdio bridge) with scoped API keys, audit logging, and automatic revision snapshots.

## [1.0.0] - 2026-12-24

### Added
- 6 built-in layout archetypes (`standard`, `editorial`, `docs-toc`, `brief`, `feature`, `landing`), custom reusable `PageTemplate`s, and Site Health structural monotony advisories.
- Optional fail-open sidecar proxies for Grammar Check, 4-mode Rewrite, Originality Check, and Text-to-Speech narration.
