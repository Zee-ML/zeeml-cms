# ZeeML CMS — Pre-Distribution & Website Guardrails

> **Purpose:** Mandatory checklist and automated gates that MUST pass before distributing `zeeml-cms` publicly (binary, `npx`, `pip`, Docker, or VSX). Prevents live users from hitting unreachable update servers, placeholder signing keys, dead links, or broken upgrade paths.

---

## 1. Website & Infrastructure Guardrails (Required on `zeeml.com`)

### G1. Live Signed Release Server (`https://releases.zeeml.com/cms/releases.json`) — **HARD BLOCKER**
- **Why:** Clicking **Check for Updates** in the Admin UI fetches `https://releases.zeeml.com/cms/releases.json`. If the domain or file is missing, users immediately see an error on day one.
- **Required Setup:**
  1. Provision a Cloudflare R2 bucket (`zeeml-releases`) behind custom domain `https://releases.zeeml.com` (Orange-Cloud proxied). Keeping release downloads on R2 isolates binary traffic from the main `zeeml.com` VPS origin.
  2. Set cache headers:
     - `/cms/releases.json`: `Cache-Control: public, max-age=300` (5-minute freshness for new releases).
     - `/cms/v*/zeeml-cms-*`: `Cache-Control: public, max-age=31536000, immutable`.
  3. Publish an initial signed `v0.1.0` `releases.json` **before** distributing `v0.1.0`.
- **Pass Criteria:**
  - `GET https://releases.zeeml.com/cms/releases.json` returns `HTTP 200 OK` + valid Ed25519 signature.
  - Clicking **Check for Updates** on a live `v0.1.0` instance returns: **"You are running the latest verified version (v0.1.0)"** (no recent updates available).

### G2. Zero Dead Links on `zeeml.com`
- Before distribution, publish and verify `HTTP 200 OK` on:
  - `https://zeeml.com/cms` — Product overview, interactive config generator, real Admin Studio screenshots (`#editor-tour`), Top 5 CMS comparison, and release changelog (`#changelog`).
  - `https://zeeml.com/docs/cms-quickstart` — Production deployment guide (`ZEEML_CMS_ENV=production`, Nginx/Caddy/Cloudflare TLS proxy, editorial workflow walkthrough, first-deploy fixes, backups, and Docker boot-time auto-migrations).
  - `https://github.com/Zee-ML/zeeml-cms/releases` — Public 4-platform releases + `SHA256SUMS.txt` (zero direct `.exe` `<a href>` links on `zeeml.com` to protect Google Safe Browsing reputation).
- Any URL referenced inside `admin_ui/` or CLI help output must return `200 OK`.

---

## 2. Cryptographic & Release Pipeline Guardrails

### G3. Production Ed25519 Key Lock (Zero Placeholder Keys) — **DONE**
- Production Ed25519 public key (`7a947f030f104f38abadd74731b5cea1e5a363147575b5f561b211af70850945`) is compiled into `DEFAULT_RELEASE_PUBKEY_HEX` in `crates/cms-server/src/updater.rs`.
- Private key is stored strictly in GitHub Actions Encrypted Secrets (`ZEEML_RELEASE_PRIVKEY`) + offline backup (never committed to git).
- Release CI (`scripts/verify_distribution_ready.js`) automatically fails if the dev placeholder key is ever re-introduced.

### G4. Cross-Platform Artifact & Checksum Parity
- Every release version in `releases.json` must publish matching binaries + SHA-256 + `size_bytes` for:
  - `windows-x86_64` (`zeeml-cms-windows-x86_64.exe`)
  - `linux-x86_64` (`zeeml-cms-linux-x86_64`)
  - `linux-aarch64` (`zeeml-cms-linux-aarch64`)
  - `macos-arm64` (`zeeml-cms-macos-arm64`)
- Every artifact URL in `releases.json` must return `HEAD 200 OK` with exact `Content-Length == size_bytes`.

### G5. End-to-End Upgrade & Rollback Staging Drill
- Before distributing `v0.1.0`, run one full staging cycle (`v0.1.0` → signed mock `v0.1.1`) verifying:
  1. `Check for Updates` verifies Ed25519 signature (`200 OK`).
  2. `Run Pre-Flight Check` surfaces conflicts cleanly.
  3. `Reject` aborts with zero DB mutations.
  4. `Accept & Fix (Recommended)` creates a snapshot, applies fixes, and `Rollback` restores exact pre-upgrade state.

---

## 3. Security, Privacy & Binary Hygiene Guardrails

### G6. Non-Loopback Dev Mode Warning & Production Fail-Closed
- Keep `ZEEML_CMS_ENV=production` fail-closed (`401` on anonymous writes even before first-run admin setup, `Secure; HttpOnly; SameSite=Strict` cookies, login brute-force `429` limiter).
- Emit a prominent startup warning if `ZEEML_CMS_HOST=0.0.0.0` is used without `ZEEML_CMS_ENV=production` or an admin account.

### G7. Zero Secret, Local Path & Footprint Leakage in Compiled Binary
- Verify release binary passes:
  - `0` occurrences of `D:\zeeml`, personal paths, server IPs, API tokens, or external personal project names.
  - `cms` remains excluded in `D:\zeeml\scripts\deploy_live_hardened.js` (`PROTECTED_PATTERNS`) so CMS code/data never leaks into the main `zeeml.com` web app deployment.
  - Binary size stays `<= 20 MB` (3.42–4.52 MB across platforms in `v1.2.0`, under `5 MB`, pure Rust, zero C FFI).

### G8. Wrapper & Registry Integrity (`npm` / `PyPI` / `Docker` / `VSX`)
- All thin installers (`npx zeeml-cms`, `pip install zeeml-cms`, `Dockerfile`) must:
  1. Download binaries exclusively from `https://releases.zeeml.com/cms/...`.
  2. Verify SHA-256 against the signed `releases.json` before executing.
  3. Set `ZEEML_CMS_CONTAINER=1` in the official `Dockerfile` so the Admin UI automatically shows Container Mode upgrade instructions (`docker pull`) instead of attempting in-place binary replacement.

---

## 4. Go / No-Go Pre-Launch Gate Summary

| Gate | Requirement | Status |
|---|---|---|
| **G1** | `https://releases.zeeml.com/cms/releases.json` live + Ed25519 signed `v1.2.0` (`v1.3.0` staged locally) | **READY** (push & tag `v1.3.0` in Phase 2) |
| **G2** | `zeeml.com/cms`, `/docs/cms-quickstart`, and GitHub Releases live (`200 OK`, 0 `.exe` links) | **DONE** (sync `v1.3.0` after Phase 3) |
| **G3** | Real production Ed25519 public key compiled into `updater.rs` | **DONE** (`7a947f030f10...`) |
| **G4** | 4-platform release binaries + SHA-256 verified via GitHub Actions CI + R2 | **STAGED** (`v1.3.0` CI will verify all 4 platforms) |
| **G5** | Staging upgrade + rollback + migration + static export + Docker auto-migration tests | **DONE** (`119/119` Rust tests passing, `0` warnings) |
| **G6** | Production fail-closed auth + brute-force limiter + `seo:ingest` RBAC + MCP + HTTP framing guards | **DONE** (`119/119` tests, `0` warnings) |
| **G7** | Deploy isolation (`PROTECTED_PATTERNS`) + under `5.00 MiB` pure-Rust binary (`437.1 KB` Wasm engine) | **READY** (Windows x64 verified locally; verify Linux x64 in CI) |
| **G8** | Official `Dockerfile` (`ZEEML_CMS_CONTAINER=1`) + thin wrappers (`npx`/`pip`/`VSX`) | **Dockerfile DONE**; `npx`/`pip`/`VSX` Phase 3 |
