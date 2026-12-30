# ZeeML CMS

A lightweight (**under 5 MB** across Linux, macOS, and Windows), single-binary, pure-Rust **Dual-Mode Content Management System** (Server-Side Rendered HTML + Headless JSON REST API + Static Site Export) with zero external runtime dependencies.

## Highlights
- **Single Portable Binary + Embedded Database (`redb`):** No Node.js, PHP, or external SQL server required (under `5 MB` across platforms; historical `v1.2.0` sizes were `3.42 MB` macOS ARM64, `3.57 MB` Linux ARM64, `3.58 MB` Windows x64, `4.52 MB` Linux x64, paired with a `437 KB` WebAssembly preview engine).
- **Zero-SEO-Loss 5-Source Migration Engine (`v1.3.0`):** Migrate from WordPress WXR XML or live WP REST API, Ghost JSON, Markdown/MDX folders (Hugo, Jekyll, Astro), CSV/JSON (Webflow, Strapi), and `sitemap.xml` crawlers via CLI (`zeeml-cms migrate`), Admin UI (**Migrate Site**), or MCP (`preview_migration`, `commit_migration`). Includes dry-run previews, automatic `301` redirect preservation, SSRF-safe media localization, atomic pre-migration snapshots, and 1-click rollback.
- **Static Site Exporter for Shared Hosting (`v1.3.0`):** Run `zeeml-cms export --out ./dist [--site-url ...] [--trailing-slash] [--clean]` to export published HTML, Markdown twins (plus `<slug>/index.md` with `--trailing-slash`), `robots.txt`, `sitemap.xml`, `rss.xml`, `llms.txt`, `llms-full.txt`, media files, Apache `.htaccess`, and Cloudflare Pages / Netlify `_redirects` for zero-VPS hosting on Hostinger/cPanel, Cloudflare Pages, Netlify, or GitHub Pages.
- **Native Zero-JS Forms, SEO Controls & Routing Parity (`v1.3.0`):** 16th typed block (`ContactForm`) with zero-JS `application/x-www-form-urlencoded` submit + `303` confirmation banner (and optional external `action_url` for static hosts), automatic trailing-slash `301` and `/<slug>/index.md` `301`, `/llms-full.txt`, editable `/robots.txt` with one-click AI crawler preset, `64 KB` sanitized CSS cap, and optional validated per-entry `extra_json_ld` (`@graph`).
- **Automated Live SEO & Crawler Intelligence (`v1.2.0`):** Pure-Rust local access log tailer (`ZEEML_CMS_ACCESS_LOG`) with cursor persistence and `logrotate` recovery, guided **Connect Live Server** wizard (VPS/Docker, free Cloudflare Worker, Next.js/Express SDK) with least-privilege `seo:ingest` tokens, daily official IPv4/IPv6 bot range sync, `CF-Connecting-IP` proxy diagnostics, 30-day SVG crawl trend chart, Search vs. AI split, avg/p95 TTFB, stale published pages, and crawl budget waste breakdown.
- **Built-In MCP Server (`v1.1.0` / `v1.3.0`):** Zero-dependency Model Context Protocol server embedded directly in the binary (`POST /mcp` Streamable HTTP + `zeeml-cms mcp` stdio bridge, plus offline `--direct` mode). Exposes 17 core tools (19 with optional AI sidecars, including `preview_migration`, `commit_migration`, and live crawler telemetry via `get_crawler_pulse`) and 3 read-only resources for Claude Code, Cursor, Antigravity, and Codex while enforcing scoped API keys, audit logging, and revision rollback.
- **Strict ID-Only Integrations:** Validated measurement IDs and tokens with zero raw `<script>` injection (`0` bytes emitted when unset) for Google Analytics 4 (`GA4`), Google Tag Manager (`GTM`), Cloudflare Web Analytics, Microsoft Clarity, Plausible, and Umami (with global Do-Not-Track toggle), plus IndexNow (`/<key>.txt`), Bing verification, HMAC-SHA256 webhooks, and pure-Rust TLS SMTP.
- **Dual-Mode Publishing:** Serves fast SEO-ready HTML pages, Markdown twins (`/<slug>.md`), `/sitemap.xml`, `/rss.xml`, `/llms.txt`, and a full `/api/v1/*` Headless REST API.
- **Per-Page Layouts & Custom Templates (`v1.0.0`):** 6 built-in layout archetypes (`standard`, `editorial`, `docs-toc`, `brief`, `feature`, `landing`), hero-free native `<h1>` rendering, sticky `"On This Page"` TOC, dynamic `WebPage`/`BlogPosting`/`Article`/`TechArticle` JSON-LD, collection defaults, reusable custom `PageTemplate`s, and Site Health structural monotony advisories.
- **Optional Writing & Audio Assistants (`v1.0.0`):** Fail-open sidecar proxies for Grammar Check, 4-mode Rewrite (`Clear`, `Concise`, `Natural`, `Formal`), Originality Check, and Text-to-Speech Audio Narration (saved to `/audio` with HTTP `206` Range streaming). Zero bloat when unconfigured.
- **Plain-English Admin Studio:** Guided 6-section sidebar, visual block editor with live Wasm preview, custom data types, rich media library (images, MP4/WebM video with HTTP `206` streaming, audio, PDFs), and a modern design system.
- **Production Security & RBAC:** **Argon2id** password hashing (`m=19456 KiB`, `t=2`, `p=1`, with transparent legacy PBKDF2 upgrade), opt-in `ZEEML_CMS_TRUSTED_PROXIES`, dual-bucket login lockout, `super_admin` / `editor` / `author` roles, scoped API tokens, SSRF-safe webhooks & pure-Rust SMTP, and immutable audit logs.
- **Signed One-Click Upgrades:** Ed25519-verified release manifests, 4-detector pre-flight conflict review (**Accept & Fix (Recommended)** vs **Reject**), and lock-free atomic snapshots with 1-click rollback.

---

## Inside the Editor: Real Screenshots & Concrete Examples

### 1. Creating & Editing Content + Live Preview
The Page Editor pairs a structured block canvas (`Hero`, `RichText`, `FeatureGrid`, `ComparisonTable`, `PricingTable`, `CodeBlock`, `Callout`, `VideoEmbed`, `ImageGallery`, `FileDownload`, `ContactForm`, `Faq`, `PostList`, `AudioEmbed`) with an instant side-by-side **Live Page Preview** powered by the `437 KB` WebAssembly renderer. Switch between **Page Preview**, **Plain Text (`.md`)**, and **SEO Check** without saving or reloading.

![ZeeML CMS Page Editor and Live Preview](docs/screenshots/editor-live-preview.png)

**Example: Creating a published entry via REST API (`POST /api/v1/entries`):**
```json
{
  "slug": "/guides/rust-cms",
  "collection": "posts",
  "status": "published",
  "template_id": "editorial",
  "seo": {
    "title": "Why We Built an Under-5 MB Rust CMS",
    "description": "How one portable binary replaces 77,000 npm files with embedded redb storage and dual HTML plus JSON output.",
    "canonical_path": "/guides/rust-cms"
  },
  "blocks": [
    { "type": "rich_text", "heading": "Zero Setup", "heading_level": 2, "paragraphs": ["Start the binary and open /admin."] }
  ]
}
```

### 2. Per-Page Layouts, Sticky TOC & Hero-Free Articles (`v1.0.0`)
Assign structural layouts per entry or per collection (`standard`, `editorial`, `docs-toc`, `brief`, `feature`, `landing`) without breaking your site-wide theme tokens. Hero-free layouts automatically emit a semantic `<h1>` header (with optional author, date, and read time), `docs-toc` builds a sticky `"On This Page"` outline from `<h2>` headings with deduplicated anchor IDs, and JSON-LD adapts automatically (`WebPage`, `BlogPosting`, `Article`, or `TechArticle`).

![ZeeML CMS Docs with Sticky TOC Layout Preview](docs/screenshots/page-layouts-docs-toc.png)

### 3. Custom Page Layouts & Sanitized Scoped Overrides (`v1.0.0`)
Create reusable custom `PageTemplate` definitions under **Design → Templates** with a base archetype, optional width/color-mode/type-scale/chrome overrides (`hide_header`, `hide_footer`), and allowlist-sanitized scoped CSS/HTML. Resolution precedence follows **Entry `template_id` → Collection `default_template_id` → `standard`**.

![ZeeML CMS Built-in and Custom Page Layouts](docs/screenshots/custom-page-layouts.png)

**Example: Saving a reusable custom layout (`POST /api/v1/page-templates`):**
```json
{
  "id": "release-note",
  "name": "Release Note",
  "archetype": "brief",
  "schema_type": "Article",
  "overrides": { "max_width_px": 720, "hide_footer": true },
  "scoped_css": ".zcms-tpl-release-note main { border-top: 2px solid #1B2F7A; }"
}
```

### 4. Optional Writing & Audio Assistants (`v1.0.0`)
Connect optional sidecar URLs (`ZEEML_AI_URL` and `ZEEML_TTS_URL`) to enable inline **Fix Grammar**, 4-mode **Rewrite** (`Clear`, `Concise`, `Natural`, `Formal`) with non-destructive word-level diff boxes, **Originality Check** inside the SEO Check tab, and 1-click **Generate Audio Narration** (chunked PCM16 WAV stitching saved to `/audio` with HTTP `206` streaming). When unset or unreachable, controls hide automatically with zero runtime errors.

![ZeeML CMS Writing and Audio Assistants](docs/screenshots/writing-audio-assistants.png)

### 5. SEO Configuration (Per-Page & Site-Wide Health)
Every page includes a collapsible **Search & Social Preview (SEO)** drawer for search summary, canonical URL, `robots`, Open Graph image + alt text, author name, and tags, with a live `0-100` SEO score as you type.

![ZeeML CMS SEO Configuration Drawer and Live Score](docs/screenshots/editor-seo-drawer.png)

Site-wide, **SEO & Search → Site Health** flags orphan pages, broken internal links, redirect chains, duplicate titles, and **Content Format Variety** advisories (non-penalizing structural monotony warnings when `>= 8` published entries in a collection share `> 85%` identical layout + block sequence):

![ZeeML CMS Site Health Audit](docs/screenshots/seo-site-health.png)

### 6. Publishing Workflows & Content Manager
Manage entries across collections, locales, and review stages (**Draft → In Review → Approved → Published**) with filters, scheduled publish/unpublish timestamps, and bulk actions. Authors can save drafts and submit for review; only Editors and Super Admins can approve and publish.

![ZeeML CMS All Pages and Publishing Workflows](docs/screenshots/publishing-workflows.png)

**Example: Moving a draft into review (`POST /api/v1/entries/workflow`):**
```json
{
  "slug": "/guides/rust-cms",
  "stage": "in_review",
  "note": "Ready for technical editor sign-off"
}
```

### 7. Custom Content Type Configuration
Define custom content types, Single Types (like global site banners), reusable field groups, optional **Default Page Layout** per collection, relations (`?populate=1`), conditional field visibility, and `private: true` fields (automatically stripped from anonymous and `read_only` API responses).

![ZeeML CMS Custom Content Type Schema Builder](docs/screenshots/custom-content-types.png)

**Example: Defining a `case_studies` schema (`POST /api/v1/schemas`):**
```json
{
  "id": "case_studies",
  "display_name": "Case Studies",
  "is_single_type": false,
  "default_template_id": "feature",
  "fields": [
    { "name": "client_name", "label": "Client", "field_type": "text", "required": true },
    { "name": "internal_margin", "label": "Internal Margin", "field_type": "number", "private": true },
    { "name": "author_ref", "label": "Author", "field_type": "relation", "relation_collection": "authors" }
  ]
}
```

### 8. Media Management
Upload images (with in-browser crop & WebP conversion), MP4/WebM video (served with O(1) RAM HTTP `206 Partial Content` Range streaming), MP3/WAV/OGG audio, and PDFs. Organize by folder, import from public URLs (SSRF-protected), edit alt/caption metadata, or replace a file in-place without breaking existing URLs.

![ZeeML CMS Rich Media Library](docs/screenshots/media-library.png)

### 9. Built-In MCP Server for AI Agents (`v1.1.0`)
Connect Claude Code, Cursor, Antigravity, or Codex straight to your live CMS using either Streamable HTTP (`POST /mcp`) or the local stdio bridge (`zeeml-cms mcp`). Zero extra dependencies, zero `admin:full` exposure, and every write records an automatic revision snapshot plus an entry in Activity History.

**Streamable HTTP config (recommended for running servers and Docker):**
```json
{
  "mcpServers": {
    "zeeml-cms": {
      "url": "http://127.0.0.1:5090/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_API_KEY"
      }
    }
  }
}
```

**Local Stdio Bridge config (single binary):**
```json
{
  "mcpServers": {
    "zeeml-cms": {
      "command": "zeeml-cms",
      "args": ["mcp", "--url", "http://127.0.0.1:5090"],
      "env": {
        "ZEEML_CMS_TOKEN": "YOUR_API_KEY"
      }
    }
  }
}
```

Set `ZEEML_CMS_MCP_ENABLED=false` to disable `/mcp` on servers that do not need agent access.

### 10. Automated Live SEO & Crawler Intelligence (`v1.2.0`)
Eliminate manual access log uploads with four automatic ingestion modes paired with official IPv4 and IPv6 bot verification:
- **Built-In Origin Capture:** Captures origin HTML, `.md`, redirect, and `404` bot hits with `CF-Connecting-IP` / `True-Client-IP` proxy resolution and a warning banner when proxy headers arrive without `ZEEML_CMS_TRUSTED_PROXIES`.
- **VPS / Docker Local Log Tailer (`ZEEML_CMS_ACCESS_LOG`):** Tails Nginx/Apache Combined, Caddy JSON, and Cloudflare NDJSON logs with persisted cursors in `cms_crawl.redb` and automatic `logrotate` truncation/rename recovery.
- **Free Cloudflare Worker Forwarder:** Generated inside **SEO & Search → Search & AI Visitors → Connect Live Server**, forwarding bot-only edge `HIT` and `MISS` requests asynchronously via `ctx.waitUntil()` using a strictly scoped `seo:ingest` API token.
- **Headless SDKs & MCP Parity:** Copy-paste Next.js and Express middleware snippets plus the read-only `get_crawler_pulse` MCP tool (`17` core tools total in `v1.3.0`).

![ZeeML CMS Automated Live SEO and Crawler Intelligence](docs/screenshots/live-seo-crawler-pulse.png)

**Example: Starting with the built-in access log tailer (native binary or Docker read-only bind mount):**
```bash
# Native VPS
ZEEML_CMS_ACCESS_LOG=/var/log/nginx/access.log \
  ZEEML_CMS_ACCESS_LOG_POLL_SECS=15 \
  ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1 \
  ./zeeml-cms start

# Docker read-only log mount
docker run -d --name zeeml-cms \
  -p 127.0.0.1:5090:5090 \
  -v zeeml_cms_data:/data \
  -v /var/log/nginx/access.log:/logs/access.log:ro \
  -e ZEEML_CMS_ACCESS_LOG=/logs/access.log \
  -e ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1 \
  -e ZEEML_CMS_SITE_URL=https://cms.example.com \
  ghcr.io/zee-ml/zeeml-cms:v1.3.0
```

---

## Quick Start

```bash
# Start locally on http://127.0.0.1:5090 (Admin Studio at /admin)
./zeeml-cms start

# Production mode (fail-closed auth, Argon2id, Secure cookies, boot auto-migrations)
ZEEML_CMS_ENV=production ZEEML_CMS_HOST=127.0.0.1 ZEEML_CMS_PORT=5090 \
  ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1 \
  ZEEML_CMS_SITE_URL=https://cms.example.com \
  ./zeeml-cms start

# Optional: enable built-in access log tailing for automated Live SEO reports (v1.2.0+)
ZEEML_CMS_ACCESS_LOG=/var/log/nginx/access.log ./zeeml-cms start

# Optional: migrate from WordPress, Ghost, Markdown, CSV/JSON, or sitemap.xml (v1.3.0)
./zeeml-cms migrate --source wordpress --input export.xml --preview

# Optional: export static site for shared hosting / FTP / Cloudflare Pages (v1.3.0)
./zeeml-cms export --out ./dist --site-url https://yoursite.com --trailing-slash --clean

# Optional: enable Writing & Audio Assistants sidecars (fail-open, env-only URLs)
ZEEML_AI_URL=http://127.0.0.1:5077 ZEEML_TTS_URL=http://127.0.0.1:5079 ./zeeml-cms start
```

Full production setup, reverse proxy configs, environment variables, and troubleshooting live at [zeeml.com/docs/cms-quickstart](https://zeeml.com/docs/cms-quickstart).

## Build from Source

```bash
cargo test --workspace
cargo build --release --bin zeeml-cms
```

## License

MIT © 2026 [ZeeML](https://zeeml.com)
