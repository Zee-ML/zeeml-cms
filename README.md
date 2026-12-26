# ZeeML CMS (`D:/zeeml/cms/`)

Lightweight single-binary **Dual-Mode (SSR + Headless) Rust CMS** with built-in **Site Health**, **Crawler Pulse**, and optional fail-open bridges to ZeeML Content AI (`M33`) and TTS (`M42`).

## Architecture
- `crates/cms-core`: Pure Rust (`serde`, `serde_json` only — zero OS/DB/network calls). Compiles natively AND to `wasm32-unknown-unknown`.
- `crates/cms-server`: Pure-Rust native binary (`redb` ACID embedded DB, zero C FFI). Serves Dual-Mode SSR HTML, `.md` twins, `/sitemap.xml`, `/llms.txt`, Headless JSON API, and `admin_ui/`.
- `admin_ui/`: Static ESM + CSS loaded from disk in dev (`0 ms` UI reload) and embedded into the binary in release mode.
- `contracts/`: Canonical OpenAPI & storage schema contract shared by future `npm`, `pip`, and `vsx` packages.

## Quick Commands
```powershell
cargo test
cargo build --target wasm32-unknown-unknown -p zeeml-cms-core
cargo run -p zeeml-cms -- init
cargo run -p zeeml-cms -- check
cargo run -p zeeml-cms -- start
```
