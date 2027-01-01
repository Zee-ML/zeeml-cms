#!/usr/bin/env node
/**
 * ZeeML CMS — Signed Release Manifest & SHA256SUMS Generator
 *
 * Scans a directory containing built platform binaries:
 *   zeeml-cms-windows-x86_64.exe
 *   zeeml-cms-linux-x86_64
 *   zeeml-cms-linux-aarch64
 *   zeeml-cms-macos-arm64
 * Computes SHA-256 + byte size for each, builds ReleaseManifestPayload,
 * and signs it via `zeeml-cms sign-manifest` using env:ZEEML_RELEASE_PRIVKEY.
 *
 * Usage:
 *   node cms/scripts/build_signed_manifest.mjs \
 *     --version 0.1.0 \
 *     --artifacts-dir ./dist-bins \
 *     --out-dir ./dist-out \
 *     --signer-bin ./dist-bins/zeeml-cms-linux-x86_64
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

function getArg(flag, fallback = '') {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const version = getArg('--version', '').replace(/^v/, '');
const artifactsDir = path.resolve(getArg('--artifacts-dir', '.'));
const outDir = path.resolve(getArg('--out-dir', './release_dist'));
const signerBin = path.resolve(getArg('--signer-bin', ''));
const baseUrl = getArg('--base-url', 'https://releases.zeeml.com/cms').replace(/\/$/, '');
const channel = getArg('--channel', 'stable');
const securityRelease = process.argv.includes('--security');
const minSchema = Number(getArg('--min-schema', '1'));
const targetSchema = Number(getArg('--target-schema', '1'));

if (!version || !signerBin) {
  console.error('Usage: build_signed_manifest.mjs --version <x.y.z> --artifacts-dir <dir> --out-dir <dir> --signer-bin <path>');
  process.exit(2);
}
if (!process.env.ZEEML_RELEASE_PRIVKEY) {
  console.error('Error: ZEEML_RELEASE_PRIVKEY env var is required to sign releases.json');
  process.exit(1);
}

const PLATFORM_FILES = {
  'windows-x86_64': 'zeeml-cms-windows-x86_64.exe',
  'linux-x86_64': 'zeeml-cms-linux-x86_64',
  'linux-aarch64': 'zeeml-cms-linux-aarch64',
  'macos-arm64': 'zeeml-cms-macos-arm64',
};

const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
const artifacts = {};
const checksumLines = [];

const verDir = path.join(outDir, 'cms', `v${version}`);
fs.mkdirSync(verDir, { recursive: true });

for (const [platform, filename] of Object.entries(PLATFORM_FILES)) {
  const src = path.join(artifactsDir, filename);
  if (!fs.existsSync(src)) {
    console.warn(`[warn] Missing binary for ${platform}: ${src}`);
    continue;
  }
  const buf = fs.readFileSync(src);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const dst = path.join(verDir, filename);
  fs.copyFileSync(src, dst);
  artifacts[platform] = {
    url: `${baseUrl}/v${version}/${filename}`,
    sha256,
    size_bytes: buf.length,
  };
  checksumLines.push(`${sha256}  ${filename}`);
}

if (Object.keys(artifacts).length === 0) {
  console.error('Error: No platform binaries found in', artifactsDir);
  process.exit(1);
}

const releaseObj = {
  version,
  released_at: nowIso,
  min_schema_version: minSchema,
  target_schema_version: targetSchema,
  security_release: securityRelease,
  highlights: [
    `ZeeML CMS v${version} (${Object.keys(artifacts).length} signed platform binaries, under 5 MB)`,
    'Blocks double-upgrades while a swapped binary awaits restart (protecting rollback snapshots and Windows .exe.old locks) and automatically cleans pending.json plus old staged binaries after activation',
    'Graceful 1-click server self-restart after binary upgrades (with automatic .exe.old cleanup), loopback open dev mode admin GET access, honest 401 upgrade status badge, CLI --version/--help flags, and Google Fonts CSP fix for /admin',
    'Zero-SEO-Loss 5-Source Migration Engine: WordPress XML/REST API, Ghost JSON, Markdown/MDX, CSV/JSON, and sitemap.xml with dry-run preview, 301 redirect preservation, SSRF-safe media downloads, and 1-click snapshot rollback',
    'Static Site Exporter (zeeml-cms export) for shared hosting/FTP/Pages with HTML, .md twins, discovery feeds, media streaming, Apache .htaccess, and Cloudflare/Netlify _redirects',
    'Native zero-JS ContactForm block, trailing-slash auto-301, /llms-full.txt, editable /robots.txt, 64 KB sanitized CSS, and validated per-entry extra_json_ld',
    'Built-in zero-dependency MCP server (17 core tools including preview_migration, commit_migration, and get_crawler_pulse + 2 optional AI tools) plus automated Live SEO log tailing',
  ],
  breaking_changes: [],
  reserved_schema_fields: [],
  artifacts,
};

const channels = {
  [channel]: releaseObj,
};
if (channel === 'stable') {
  channels.beta = releaseObj;
}

const payload = {
  manifest_version: 1,
  generated_at: nowIso,
  channels,
};

const tmpPayloadPath = path.join(outDir, 'payload.tmp.json');
fs.writeFileSync(tmpPayloadPath, JSON.stringify(payload, null, 2), 'utf8');

const signedJson = execFileSync(signerBin, ['sign-manifest', tmpPayloadPath], {
  env: process.env,
  encoding: 'utf8',
});
fs.unlinkSync(tmpPayloadPath);

const manifestOut = path.join(outDir, 'cms', 'releases.json');
fs.writeFileSync(manifestOut, signedJson.trim() + '\n', 'utf8');
fs.writeFileSync(path.join(verDir, 'SHA256SUMS.txt'), checksumLines.join('\n') + '\n', 'utf8');

console.log(`Signed manifest written to ${manifestOut}`);
console.log(`Platforms included: ${Object.keys(artifacts).join(', ')}`);
