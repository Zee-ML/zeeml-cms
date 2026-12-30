# Security Policy & Architecture

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.3.x` | Yes |
| `1.2.x` | Security fixes only |
| `1.1.x` | Security fixes only |
| `1.0.x` | No (upgrade to `1.3.x`) |
| `0.1.x` | No (upgrade to `1.3.x`) |

## Reporting a Vulnerability

Do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately by email to:

**security@zeeml.com**

Include steps to reproduce, affected version, and any relevant HTTP traces or configuration details. We acknowledge reports within 48 hours and provide a remediation timeline after triage.

---

## Cryptographic Primitives

ZeeML CMS uses audited pure-Rust cryptographic crates (zero C/C++ FFI):

- **Password hashing:** `argon2` (`Argon2id` v0x13, OWASP parameters `m=19456 KiB`, `t=2`, `p=1`, 16-byte CSPRNG salt via `getrandom`). Legacy `pbkdf2_sha256$` hashes from early `0.1.x` builds remain readable and are transparently upgraded to Argon2id on the next successful sign-in.
- **Digests & MACs:** `sha2` (`SHA-256`) and `hmac` (`HMAC-SHA256`) for session token hashing, API token hashing, webhook signatures, and release SHA-256 checksum verification.
- **Constant-time comparisons:** `subtle::ConstantTimeEq` for all password, token, and secret comparisons.
- **Release signatures:** `ed25519-dalek` verifying signed update manifests (`https://releases.zeeml.com/cms/releases.json`) against the compiled production public key before downloading or swapping binaries.
- **TLS:** `rustls` + `webpki-roots` for outbound HTTPS (release updates, webhooks, remote media fetches) and SMTPS/STARTTLS email delivery.

---

## Reverse Proxy & Login Lockout Model

ZeeML CMS is designed to bind to `127.0.0.1:5090` behind a TLS-terminating reverse proxy (Nginx, Caddy, or Cloudflare Tunnel).

- **Explicit trusted proxies (`ZEEML_CMS_TRUSTED_PROXIES`):** By default, `ZEEML_CMS_TRUSTED_PROXIES` is empty and `X-Real-IP` / `X-Forwarded-For` headers are ignored so direct callers cannot spoof client IPs. When running behind Nginx or Caddy on the same host, set:
  ```bash
  ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1
  ```
- **Header selection:** When the TCP peer IP is in `ZEEML_CMS_TRUSTED_PROXIES`, ZeeML CMS checks `CF-Connecting-IP`, `True-Client-IP`, and `X-Real-IP` (in that order, rejecting trusted-proxy IPs), or scans `X-Forwarded-For` from right to left to select the rightmost untrusted hop. Leftmost client-prepended `X-Forwarded-For` entries are never trusted. If proxy headers arrive while `ZEEML_CMS_TRUSTED_PROXIES` is empty, `/admin` displays a proxy configuration warning banner.
- **Dual-bucket login throttling:** Failed attempts to `POST /api/v1/auth/login` are tracked in two 15-minute sliding windows:
  - Per `(client_ip, email)` pair: **5 failures / 15 minutes** (prevents targeted credential stuffing without locking out other users behind the same office NAT or VPN).
  - Per `client_ip`: **20 failures / 15 minutes** (blocks single-IP email spraying across accounts).

---

## Application Security Controls

- **Production fail-closed writes:** Setting `ZEEML_CMS_ENV=production` requires authentication on all write endpoints (`401 Unauthorized`), enforces `Secure; HttpOnly; SameSite=Strict` session cookies, and enforces same-origin `Origin`/`Host` CSRF validation (`403 Forbidden`).
- **Role-based access control (RBAC):** `super_admin`, `editor`, and `author` roles plus scoped API tokens (`read_only`, `full_access`, `custom`) and transfer tokens (`pull`, `push`, `full`).
- **HTML & redirect hygiene:** Strict allowlist HTML sanitizer strips `<script>`, event handlers, and `javascript:` / `vbscript:` / `data:` URLs; redirect targets strip `\r`, `\n`, and `\0` to prevent CRLF header injection.
- **SSRF protection:** Webhook delivery and remote media ingestion block loopback, RFC 1918 private ranges, link-local metadata endpoints (`169.254.169.254`), and IPv6 ULA/loopback addresses.
- **Resource bounds:** Strict header line limits (`414`/`431`), pre-auth body size caps (`413`), concurrency cap (`503`), socket timeouts, and O(1) RAM HTTP `206`/`416` media streaming.
- **Sidecar & template isolation (`1.0.0`):** Optional AI/TTS URLs (`ZEEML_AI_URL`, `ZEEML_TTS_URL`) and Bearer keys are strictly env-only (never editable in the Admin UI), bounded by response size caps (`2 MB` AI JSON, `24 MB` TTS JSON), and gated by a concurrency semaphore (`ZEEML_AI_MAX_CONCURRENT`, returning `429 Retry-After: 3` so SSR traffic never stalls). Custom `PageTemplate` CSS and wrapper HTML pass the same strict allowlist sanitizers and reject built-in ID overwrites/deletions.
- **MCP & Live SEO isolation (`1.1.0` / `1.2.0`):** The built-in `/mcp` endpoint enforces scoped API tokens, rejects transfer tokens, and never exposes `admin:full` actions (user management, API token minting, binary upgrades, or backup downloads). Custom tokens scoped strictly to `seo:ingest` may only call `POST /api/v1/seo/logs/ingest` (`403 Forbidden` on entries, media, users, and system settings). Daily official bot IP range sync fetches strictly from a compiled-in HTTPS allowlist of official crawler feeds with SSRF checks and falls back cleanly to built-in CIDRs when offline (`ZEEML_CMS_BOT_IP_SYNC=0`).
- **Hardening, Migration & Static Export Guards (`1.3.0`):**
  - Invalid or revoked `Authorization` headers fail closed with `401 Unauthorized` on non-public-auth `/api/v1/*` routes instead of falling back to anonymous access.
  - Strict HTTP request framing rejects duplicate/conflicting `Content-Length` and `Content-Length` + `Transfer-Encoding` (`400 Bad Request`) and unsupported `Transfer-Encoding` (`501 Not Implemented`), enforces short header-read timeouts, and emits `X-Frame-Options: DENY`, Content-Security-Policy on `/admin` and JSON APIs, `CSP: sandbox` plus `Content-Disposition: attachment` on non-media `/media/*` assets, and `Referrer-Policy: strict-origin-when-cross-origin`.
  - Public form submissions (`POST /api/v1/forms/submit`) enforce per-IP rate limiting (`10 req/60s`, returning `429 Too Many Requests`), `_hp` honeypot filtering, and local-only `source_slug` open-redirect sanitization for `application/x-www-form-urlencoded` `303 See Other` redirects.
  - Role changes, user deletions, and password changes immediately revoke affected sessions, paired with an hourly expired-session sweep.
  - Migration imports enforce SSRF checks, bounded media downloads (`250` images, `90s` total budget), and a `2 MB` HTML cap. The static exporter (`zeeml-cms export`) refuses filesystem root targets, path traversal segments, and directories overlapping `ZEEML_CMS_DATA_DIR`.
