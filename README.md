# ZeeML CMS

A lightweight (~3 MB), single-binary, pure-Rust **Dual-Mode Content Management System** (Server-Side Rendered HTML + Headless JSON REST API) with zero external runtime dependencies.

## Highlights
- **Single Portable Binary + Embedded Database (`redb`):** No Node.js, PHP, Docker, or external SQL server required.
- **Dual-Mode Publishing:** Serves fast SEO-ready HTML pages, Markdown twins (`/<slug>.md`), `/sitemap.xml`, `/rss.xml`, `/llms.txt`, and a full `/api/v1/*` Headless REST API.
- **Modern Admin Studio:** Guided 6-section sidebar, visual page & block editor, custom data types & reusable components, rich media library (images, MP4/WebM video with HTTP `206` streaming, audio, PDFs), and a modern design system with custom theme shell.
- **Enterprise Security & RBAC:** PBKDF2-HMAC-SHA256 auth, `super_admin` / `editor` / `author` roles, scoped API tokens, login rate limiting, SSRF-protected webhooks & pure-Rust SMTP, and immutable audit logs.
- **Signed One-Click Upgrades:** Ed25519-verified release manifests, 4-detector pre-flight conflict review (**Accept & Fix (Recommended)** vs **Reject**), and lock-free atomic snapshots with one-click rollback.

## Quick Start

```bash
# Start locally on http://127.0.0.1:5090 (Admin Studio at /admin)
./zeeml-cms start

# Production mode (fail-closed auth, Secure cookies)
ZEEML_CMS_ENV=production ZEEML_CMS_HOST=0.0.0.0 ZEEML_CMS_PORT=5090 ./zeeml-cms start
```

## Build from Source

```bash
cargo test --workspace
cargo build --release --bin zeeml-cms
```

## License

MIT © 2026 [ZeeML](https://zeeml.com)
