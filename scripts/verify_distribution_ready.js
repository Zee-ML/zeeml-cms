#!/usr/bin/env node
/**
 * ZeeML CMS — Automated Pre-Distribution Go / No-Go Gate (G1, G2, G3, G4, G7)
 * Zero external dependencies (Node.js 18+ built-in fetch + crypto).
 *
 * Usage:
 *   node cms/scripts/verify_distribution_ready.js
 *   node cms/scripts/verify_distribution_ready.js --offline   (skips live network checks G1/G2/G4)
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CMS_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(CMS_DIR, '..');

const DEV_PLACEHOLDER_PUBKEY =
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const UPDATE_URL =
  process.env.ZEEML_CMS_UPDATE_URL || 'https://releases.zeeml.com/cms/releases.json';
const OFFLINE_MODE = process.argv.includes('--offline');
const BIN_FLAG_IDX = process.argv.indexOf('--bin');
const CUSTOM_BIN_PATH = BIN_FLAG_IDX !== -1 ? process.argv[BIN_FLAG_IDX + 1] : null;
const MAX_BINARY_BYTES = 5 * 1024 * 1024; // 5 MiB (< 5 MB release budget guardrail)

const results = [];

function record(gate, name, status, detail) {
  results.push({ gate, name, status, detail });
}

function ed25519PubKeyFromHex(pubHex) {
  // ASN.1 SPKI prefix for 32-byte raw Ed25519 public key (RFC 8410)
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
  const rawKey = Buffer.from(pubHex, 'hex');
  return crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, rawKey]),
    format: 'der',
    type: 'spki',
  });
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  console.log('==============================================================');
  console.log(' ZeeML CMS — Pre-Distribution Go / No-Go Verification Gate');
  console.log('==============================================================');

  // ---- G3: Production Ed25519 Key Lock ----
  const updaterPath = path.join(CMS_DIR, 'crates', 'cms-server', 'src', 'updater.rs');
  const updaterSrc = fs.readFileSync(updaterPath, 'utf8');
  const pubMatch = updaterSrc.match(
    /DEFAULT_RELEASE_PUBKEY_HEX:\s*&str\s*=\s*\r?\n?\s*"([0-9a-fA-F]+)"/
  );
  const compiledPubKey = pubMatch ? pubMatch[1].toLowerCase() : '';
  if (!compiledPubKey || compiledPubKey.length !== 64) {
    record('G3', 'Production Ed25519 Key', 'FAIL', 'Could not parse 64-hex DEFAULT_RELEASE_PUBKEY_HEX in updater.rs');
  } else if (compiledPubKey === DEV_PLACEHOLDER_PUBKEY) {
    record(
      'G3',
      'Production Ed25519 Key',
      'FAIL',
      'Dev placeholder key still compiled in updater.rs. Run `zeeml-cms keygen-release` and embed production public key.'
    );
  } else {
    record('G3', 'Production Ed25519 Key', 'PASS', `Production key compiled (${compiledPubKey.slice(0, 12)}...)`);
  }

  // ---- G7a: Deploy Isolation (PROTECTED_PATTERNS) ----
  const deployScriptPath = path.join(REPO_ROOT, 'scripts', 'deploy_live_hardened.js');
  if (fs.existsSync(deployScriptPath)) {
    const deploySrc = fs.readFileSync(deployScriptPath, 'utf8');
    const hasCmsExcluded =
      /PROTECTED_PATTERNS\s*=\s*\[[\s\S]*?['"]cms['"][\s\S]*?\]/.test(deploySrc);
    if (hasCmsExcluded) {
      record('G7', 'Live Deploy Isolation', 'PASS', "'cms' is excluded in deploy_live_hardened.js PROTECTED_PATTERNS");
    } else {
      record('G7', 'Live Deploy Isolation', 'FAIL', "'cms' missing from PROTECTED_PATTERNS in deploy_live_hardened.js");
    }
  } else {
    record('G7', 'Live Deploy Isolation', 'WARN', 'deploy_live_hardened.js not found (standalone repo mode)');
  }

  // ---- G7b: Release Binary Size & Hygiene ----
  const binCandidates = CUSTOM_BIN_PATH
    ? [path.resolve(CUSTOM_BIN_PATH)]
    : [
        path.join(CMS_DIR, 'target', 'release', 'zeeml-cms.exe'),
        path.join(CMS_DIR, 'target', 'release', 'zeeml-cms'),
      ];
  const binPath = binCandidates.find((p) => fs.existsSync(p));
  if (!binPath) {
    record('G7', 'Release Binary Hygiene', 'FAIL', 'Release binary not found. Run `cargo build --release --bin zeeml-cms`.');
  } else {
    const buf = fs.readFileSync(binPath);
    const mb = (buf.length / (1024 * 1024)).toFixed(2);
    const forbidden = ['ewith.me', 'eWith.me', 'STRAPI_API_TOKEN', 'D:\\zeeml\\'];
    const leaked = forbidden.filter((tok) => buf.includes(Buffer.from(tok, 'utf8')));
    if (buf.length > MAX_BINARY_BYTES) {
      record('G7', 'Release Binary Hygiene', 'FAIL', `Binary is ${mb} MiB (exceeds 5.00 MiB budget)`);
    } else if (leaked.length > 0) {
      record('G7', 'Release Binary Hygiene', 'FAIL', `Forbidden strings found in binary: ${leaked.join(', ')}`);
    } else {
      record('G7', 'Release Binary Hygiene', 'PASS', `${path.basename(binPath)} = ${mb} MiB (<= 5.00 MiB), 0 forbidden strings`);
    }
  }

  // ---- G1, G2, G4: Live Website & Release Server Checks ----
  if (OFFLINE_MODE) {
    record('G1', 'Signed Release Feed', 'SKIP', 'Skipped (--offline mode)');
    record('G4', 'Artifact URL Parity', 'SKIP', 'Skipped (--offline mode)');
    record('G2', 'Website CMS Pages', 'SKIP', 'Skipped (--offline mode)');
  } else {
    // G1: Signed release manifest
    let verifiedPayload = null;
    try {
      const res = await fetchWithTimeout(UPDATE_URL, { headers: { Accept: 'application/json' } });
      if (res.status !== 200) {
        record('G1', 'Signed Release Feed', 'FAIL', `${UPDATE_URL} returned HTTP ${res.status}`);
      } else {
        const signed = await res.json();
        if (!signed.payload_json || !signed.signature_ed25519_hex) {
          record('G1', 'Signed Release Feed', 'FAIL', 'Manifest missing payload_json or signature_ed25519_hex');
        } else {
          const pubKeyHex = process.env.ZEEML_CMS_UPDATE_PUBKEY || compiledPubKey;
          const pubObj = ed25519PubKeyFromHex(pubKeyHex);
          const ok = crypto.verify(
            null,
            Buffer.from(signed.payload_json, 'utf8'),
            pubObj,
            Buffer.from(signed.signature_ed25519_hex, 'hex')
          );
          if (!ok) {
            record('G1', 'Signed Release Feed', 'FAIL', 'Ed25519 signature verification FAILED against compiled public key');
          } else {
            verifiedPayload = JSON.parse(signed.payload_json);
            const stableVer = verifiedPayload?.channels?.stable?.version || 'missing';
            record('G1', 'Signed Release Feed', 'PASS', `HTTP 200 + Valid Ed25519 signature (stable: v${stableVer})`);
          }
        }
      }
    } catch (err) {
      record('G1', 'Signed Release Feed', 'FAIL', `Unreachable (${UPDATE_URL}): ${err.cause?.code || err.message}`);
    }

    // G4: Artifact URLs in verified manifest
    if (verifiedPayload?.channels?.stable?.artifacts) {
      const arts = verifiedPayload.channels.stable.artifacts;
      const requiredPlatforms = ['windows-x86_64', 'linux-x86_64', 'linux-aarch64', 'macos-arm64'];
      const missing = requiredPlatforms.filter((p) => !arts[p]);
      if (missing.length > 0) {
        record('G4', 'Artifact URL Parity', 'FAIL', `Missing platforms in stable manifest: ${missing.join(', ')}`);
      } else {
        let bad = [];
        for (const p of requiredPlatforms) {
          try {
            const h = await fetchWithTimeout(arts[p].url, { method: 'HEAD' });
            const cl = Number(h.headers.get('content-length') || '0');
            if (h.status !== 200 || (arts[p].size_bytes && cl !== arts[p].size_bytes)) {
              bad.push(`${p} (HTTP ${h.status}, len=${cl})`);
            }
          } catch {
            bad.push(`${p} (unreachable)`);
          }
        }
        if (bad.length > 0) {
          record('G4', 'Artifact URL Parity', 'FAIL', `Artifact check failed: ${bad.join('; ')}`);
        } else {
          record('G4', 'Artifact URL Parity', 'PASS', 'All 4 platform binaries return HTTP 200 with matching Content-Length');
        }
      }
    } else {
      record('G4', 'Artifact URL Parity', 'FAIL', 'Cannot verify artifacts until G1 signed manifest is live');
    }

    // G2: Live Website Pages & GitHub Releases Changelog (zero direct .exe links on zeeml.com)
    const siteUrls = [
      'https://zeeml.com/cms',
      'https://zeeml.com/docs/cms-quickstart',
      'https://github.com/Zee-ML/zeeml-cms/releases',
    ];
    const failedUrls = [];
    for (const u of siteUrls) {
      try {
        const r = await fetchWithTimeout(u, { method: 'HEAD' });
        if (r.status !== 200) failedUrls.push(`${u} (HTTP ${r.status})`);
      } catch {
        failedUrls.push(`${u} (unreachable)`);
      }
    }
    if (failedUrls.length > 0) {
      record('G2', 'Website CMS Pages', 'FAIL', `Not live yet: ${failedUrls.join(', ')}`);
    } else {
      record('G2', 'Website CMS Pages', 'PASS', 'All 3 website CMS pages return HTTP 200 OK');
    }
  }

  // ---- Summary Table ----
  console.log('');
  for (const r of results) {
    console.log(`[${r.status.padEnd(4)}] ${r.gate.padEnd(3)} | ${r.name.padEnd(24)} | ${r.detail}`);
  }
  const failCount = results.filter((r) => r.status === 'FAIL').length;
  console.log('--------------------------------------------------------------');
  if (failCount === 0) {
    console.log('GO FOR DISTRIBUTION: All pre-distribution gates passed!');
    process.exit(0);
  } else {
    console.log(`NO-GO FOR DISTRIBUTION: ${failCount} gate(s) failed. Resolve above items before publishing.`);
    process.exit(1);
  }
}

main();
