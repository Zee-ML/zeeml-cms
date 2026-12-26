# ZeeML CMS

A lightweight (~3 MB), single-binary, pure-Rust **Dual-Mode Content Management System** (Server-Side Rendered HTML + Headless JSON REST API) with zero external runtime dependencies.

## Highlights
- **Single Portable Binary + Embedded Database (`redb`):** No Node.js, PHP, or external SQL server required.
- **Dual-Mode Publishing:** Serves fast SEO-ready HTML pages, Markdown twins (`/<slug>.md`), `/sitemap.xml`, `/rss.xml`, `/llms.txt`, and a full `/api/v1/*` Headless REST API.
- **Plain-English Admin Studio:** Guided 6-section sidebar, visual block editor with live Wasm preview, custom data types, rich media library (images, MP4/WebM video with HTTP `206` streaming, audio, PDFs), and a modern design system.
- **Production Security & RBAC:** PBKDF2-HMAC-SHA256 auth, `super_admin` / `editor` / `author` roles, scoped API tokens, login brute-force throttling, SSRF-safe webhooks & pure-Rust SMTP, and immutable audit logs.
- **Signed One-Click Upgrades:** Ed25519-verified release manifests, 4-detector pre-flight conflict review (**Accept & Fix (Recommended)** vs **Reject**), and lock-free atomic snapshots with 1-click rollback.

---

## Inside the Editor: Real Screenshots & Concrete Examples

### 1. Creating & Editing Content + Live Preview
The Page Editor pairs a structured block canvas (`Hero`, `RichText`, `FeatureGrid`, `ComparisonTable`, `PricingTable`, `CodeBlock`, `Callout`, `VideoEmbed`, `ImageGallery`, `FileDownload`, `Faq`, `PostList`) with an instant side-by-side **Live Page Preview** powered by the `362 KB` WebAssembly renderer. Switch between **Page Preview**, **Plain Text (`.md`)**, and **SEO Check** without saving or reloading.

![ZeeML CMS Page Editor and Live Preview](docs/screenshots/editor-live-preview.png)

**Example: Creating a published entry via REST API (`POST /api/v1/entries`):**
```json
{
  "slug": "/guides/rust-cms",
  "collection": "posts",
  "status": "published",
  "seo": {
    "title": "Why We Built a 3 MB Rust CMS",
    "description": "How one portable binary replaces 77,000 npm files with embedded redb storage and dual HTML plus JSON output.",
    "canonical_path": "/guides/rust-cms"
  },
  "blocks": [
    { "type": "hero", "heading": "One 3 MB Binary", "subheading": "Fast HTML and a clean JSON API." },
    { "type": "rich_text", "heading": "Zero Setup", "heading_level": 2, "paragraphs": ["Start the binary and open /admin."] }
  ]
}
```

### 2. SEO Configuration (Per-Page & Site-Wide Health)
Every page includes a collapsible **Search & Social Preview (SEO)** drawer for search summary, canonical URL, `robots`, Open Graph image + alt text, author name, and tags, with a live `0-100` SEO score as you type.

![ZeeML CMS SEO Configuration Drawer and Live Score](docs/screenshots/editor-seo-drawer.png)

Site-wide, **SEO & Search → Site Health** flags orphan pages, broken internal links, redirect chains, and duplicate titles in one table:

![ZeeML CMS Site Health Audit](docs/screenshots/seo-site-health.png)

### 3. Publishing Workflows & Content Manager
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

### 4. Custom Content Type Configuration
Define custom content types, Single Types (like global site banners), reusable field groups, relations (`?populate=1`), conditional field visibility, and `private: true` fields (automatically stripped from anonymous and `read_only` API responses).

![ZeeML CMS Custom Content Type Schema Builder](docs/screenshots/custom-content-types.png)

**Example: Defining a `case_studies` schema (`POST /api/v1/schemas`):**
```json
{
  "id": "case_studies",
  "display_name": "Case Studies",
  "is_single_type": false,
  "fields": [
    { "name": "client_name", "label": "Client", "field_type": "text", "required": true },
    { "name": "internal_margin", "label": "Internal Margin", "field_type": "number", "private": true },
    { "name": "author_ref", "label": "Author", "field_type": "relation", "relation_collection": "authors" }
  ]
}
```

### 5. Media Management
Upload images (with in-browser crop & WebP conversion), MP4/WebM video (served with O(1) RAM HTTP `206 Partial Content` Range streaming), MP3/WAV/OGG audio, and PDFs. Organize by folder, import from public URLs (SSRF-protected), edit alt/caption metadata, or replace a file in-place without breaking existing URLs.

![ZeeML CMS Rich Media Library](docs/screenshots/media-library.png)

---

## Quick Start

```bash
# Start locally on http://127.0.0.1:5090 (Admin Studio at /admin)
./zeeml-cms start

# Production mode (fail-closed auth, Secure cookies, boot auto-migrations)
ZEEML_CMS_ENV=production ZEEML_CMS_HOST=127.0.0.1 ZEEML_CMS_PORT=5090 ./zeeml-cms start
```

Full production setup, reverse proxy configs, and troubleshooting live at [zeeml.com/docs/cms-quickstart](https://zeeml.com/docs/cms-quickstart).

## Build from Source

```bash
cargo test --workspace
cargo build --release --bin zeeml-cms
```

## License

MIT © 2026 [ZeeML](https://zeeml.com)
