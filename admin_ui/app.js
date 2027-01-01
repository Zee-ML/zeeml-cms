const VIBE_PRESETS = [
  { id: 'editorial-navy', label: 'Editorial Navy', bg_surface: '#f8fafc', bg_card: '#ffffff', text_primary: '#0f172a', text_muted: '#475569', accent: '#1e3a8a', border: '#e2e8f0', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "Georgia, 'Times New Roman', serif", radius_px: 10, max_width_px: 880 },
  { id: 'warm-paper', label: 'Warm Paper', bg_surface: '#fffdf8', bg_card: '#ffffff', text_primary: '#1e293b', text_muted: '#475569', accent: '#9a3412', border: '#fed7aa', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "Georgia, 'Times New Roman', serif", radius_px: 10, max_width_px: 800 },
  { id: 'modern-slate', label: 'Modern Slate', bg_surface: '#f1f5f9', bg_card: '#ffffff', text_primary: '#0f172a', text_muted: '#475569', accent: '#0f4c81', border: '#cbd5e1', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "system-ui, -apple-system, 'Segoe UI', sans-serif", radius_px: 12, max_width_px: 1020 },
  { id: 'minimal-ink', label: 'Minimal Ink', bg_surface: '#fafaf9', bg_card: '#ffffff', text_primary: '#1c1917', text_muted: '#57534e', accent: '#292524', border: '#e7e5e4', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "Georgia, 'Times New Roman', serif", radius_px: 6, max_width_px: 860 },
  { id: 'emerald-saas', label: 'Emerald SaaS', bg_surface: '#f0fdf4', bg_card: '#ffffff', text_primary: '#052e16', text_muted: '#3f6212', accent: '#047857', border: '#bbf7d0', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "system-ui, -apple-system, 'Segoe UI', sans-serif", radius_px: 12, max_width_px: 1000 },
  { id: 'royal-studio', label: 'Royal Studio', bg_surface: '#faf5ff', bg_card: '#ffffff', text_primary: '#1e1b4b', text_muted: '#4c1d95', accent: '#6d28d9', border: '#ddd6fe', font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif", font_heading: "system-ui, -apple-system, 'Segoe UI', sans-serif", radius_px: 12, max_width_px: 960 }
];

const GOAL_SECTION_DEFAULTS = {
  saas: ['hero', 'feature_grid', 'pricing_table', 'faq', 'cta_banner'],
  blog: ['hero', 'rich_text', 'post_list', 'callout', 'faq'],
  agency: ['hero', 'feature_grid', 'comparison_table', 'faq', 'cta_banner'],
  docs: ['hero', 'rich_text', 'callout', 'post_list', 'faq'],
  portfolio: ['hero', 'feature_grid', 'rich_text', 'cta_banner']
};

function mixHexWithWhite(hex, whiteRatio) {
  const clean = hex.replace('#', '');
  if (clean.length !== 6) return '#f8fafc';
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  const mix = (c) => Math.round(c * (1 - whiteRatio) + 255 * whiteRatio).toString(16).padStart(2, '0');
  return `#${mix(r)}${mix(g)}${mix(b)}`;
}

function buildAutoHarmonyTheme(accentHex, name = 'brand-harmony') {
  return {
    name,
    bg_surface: mixHexWithWhite(accentHex, 0.95),
    bg_card: '#ffffff',
    text_primary: '#0f172a',
    text_muted: '#475569',
    accent: accentHex,
    border: mixHexWithWhite(accentHex, 0.78),
    font_sans: "system-ui, -apple-system, 'Segoe UI', sans-serif",
    font_heading: "system-ui, -apple-system, 'Segoe UI', sans-serif",
    radius_px: 10,
    max_width_px: 960
  };
}

const state = {
  entries: [],
  activeEntry: null,
  originalSlug: null,
  isDirty: false,
  theme: null,
  layout: null,
  templates: [],
  pageTemplates: { built_in: [], custom: [], all: [] },
  media: [],
  redirects: [],
  integrations: null,
  webhooks: [],
  webhookDeliveries: [],
  webhookHeadersDraft: [],
  tokens: [],
  users: [],
  schemas: [],
  components: [],
  compFieldsDraft: [{ name: 'headline', label: 'Headline', field_type: 'text', required: true }],
  publicPolicy: { entries_read: true, media_read: true, theme_layout_read: true, schemas_read: true, seo_read: true, forms_submit: true },
  smtpConfig: { host: '', port: 587, username: '', password: '', from_email: '', from_name: 'ZeeML CMS', use_tls: true },
  auditLogs: [],
  transferTokens: [],
  branding: { app_title: 'ZeeML CMS', menu_logo_url: null, auth_logo_url: null },
  themeShell: { enabled: false, custom_header_html: '', custom_footer_html: '', custom_css: '' },
  schemaFieldsDraft: [{ name: 'sku', label: 'SKU', field_type: 'uid', required: true, unique: true, private: false, enum_options: [], relation_collection: '', relation_many: false, component_id: '', allowed_components: [], condition: null }],
  cmSelected: new Set(),
  cmPage: 1,
  cmVisibleCols: { collection: true, locale: true, status: true, schedule: true, updated: true },
  mediaView: 'grid',
  editingMediaId: null,
  authStatus: { has_admin: false, authenticated: false, user: null, auth_type: 'none' },
  submissions: [],
  siteHealth: null,
  crawlerPulse: null,
  seoSnippets: null,
  seoWizardTab: 'vps_log_tailer',
  seoIngestToken: '',
  wizardGoal: 'saas',
  wizardTheme: { ...VIBE_PRESETS[0], name: 'editorial-navy' },
  previewMode: 'html',
  aiStatus: {
    ai: { configured: false, reachable: false, tools: [] },
    tts: { configured: false, reachable: false, voices: [] }
  },
  migrate: {
    source: 'wordpress_wxr',
    markdownFiles: [],
    lastPreview: null,
    lastReport: null,
    actionFilter: 'all',
    detectedHeaders: [],
    customMapping: {}
  },
  wasm: null
};

const $ = (id) => document.getElementById(id);

function formatFriendlyError(raw) {
  const s = String(raw || '').trim();
  if (!s) return { title: 'Action could not be completed', detail: 'Please try again or refresh the page.' };
  const lower = s.toLowerCase();
  if (lower.includes('failed to fetch') || lower.includes('networkerror')) {
    return {
      title: 'Cannot reach the CMS server',
      detail: 'Make sure the ZeeML CMS server is running, then refresh this page and try again.'
    };
  }
  if (lower.includes('dns resolution failed') || lower.includes('no such host') || lower.includes('could not reach update server')) {
    return {
      title: 'Update server unreachable',
      detail: s.includes('Check your internet')
        ? s
        : 'Could not reach the ZeeML release server. Check your internet connection, or set ZEEML_CMS_UPDATE_URL if you host a private mirror.'
    };
  }
  if (lower.includes('too many failed login attempts') || lower.includes('http 429')) {
    return {
      title: 'Too many attempts',
      detail: s
    };
  }
  if (lower.includes('payload too large') || lower.includes('http 413')) {
    return {
      title: 'File is too large',
      detail: 'Reduce the file size (images up to 5 MB, PDFs up to 20 MB, audio up to 25 MB, videos up to 50 MB) and try uploading again.'
    };
  }
  if (lower.includes('forbidden: role')) {
    return {
      title: 'Permission required',
      detail: `${s}. Sign in with a Super Admin or Editor account to perform this action.`
    };
  }
  if (lower.includes('cross-origin write blocked') || lower.includes('csrf')) {
    return {
      title: 'Security check blocked request',
      detail: 'Reload the dashboard directly from its own URL and try again.'
    };
  }
  if (lower.includes('ssrf') || lower.includes('private/loopback') || lower.includes('blocked local')) {
    return {
      title: 'URL blocked for security',
      detail: 'Local or private network URLs are blocked. Please enter a public https:// URL.'
    };
  }
  if (lower.includes('custom html shell disallows')) {
    return {
      title: 'Unsafe HTML blocked',
      detail: `${s}. Remove scripts, iframes, or inline event handlers (like onclick/onload) and save again.`
    };
  }
  if (lower.includes('invalid') && lower.includes('json')) {
    return {
      title: 'Invalid input format',
      detail: 'Check that all required fields are filled out properly and try again.'
    };
  }
  return { title: '', detail: s };
}

function showToast(msg, kind = 'auto') {
  const el = $('zcms-toast');
  if (!el) return;
  const raw = String(msg || '');
  const lower = raw.toLowerCase();
  let resolvedKind = kind;
  if (resolvedKind === 'auto') {
    if (
      lower.includes('failed') ||
      lower.includes('error') ||
      lower.includes('invalid') ||
      lower.includes('could not') ||
      lower.includes('blocked') ||
      lower.includes('forbidden') ||
      lower.includes('unauthorized') ||
      lower.includes('not found') ||
      lower.includes('security check') ||
      lower.includes('denied') ||
      lower.includes('rejected')
    ) {
      resolvedKind = 'error';
    } else if (lower.includes('warning') || lower.includes('aborted') || lower.includes('cancelled')) {
      resolvedKind = 'warn';
    } else if (
      lower.includes('saved') ||
      lower.includes('created') ||
      lower.includes('deleted') ||
      lower.includes('updated') ||
      lower.includes('restored') ||
      lower.includes('complete') ||
      lower.includes('copied') ||
      lower.includes('verified') ||
      lower.includes('latest version')
    ) {
      resolvedKind = 'ok';
    } else {
      resolvedKind = 'info';
    }
  }

  el.classList.remove('is-hidden', 'zcms-toast-error', 'zcms-toast-warn', 'zcms-toast-ok');
  if (resolvedKind === 'error') el.classList.add('zcms-toast-error');
  else if (resolvedKind === 'warn') el.classList.add('zcms-toast-warn');
  else if (resolvedKind === 'ok') el.classList.add('zcms-toast-ok');

  const display = resolvedKind === 'error' ? formatFriendlyError(raw) : { title: '', detail: raw };
  el.innerHTML = `<div style="flex:1">${display.title ? `<div style="font-weight:700;margin-bottom:.15rem">${escapeAttr(display.title)}</div>` : ''}<div>${escapeAttr(display.detail)}</div></div><button type="button" class="zcms-toast-close" aria-label="Dismiss notification">&times;</button>`;
  el.querySelector('.zcms-toast-close')?.addEventListener('click', () => el.classList.add('is-hidden'));

  clearTimeout(showToast._t);
  const ttl = resolvedKind === 'error' || resolvedKind === 'warn' ? 8500 : 3200;
  showToast._t = setTimeout(() => el.classList.add('is-hidden'), ttl);
}

async function apiJson(url, opts = {}) {
  try {
    const res = await fetch(url, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts
    });
    const data = await res.json().catch(() => ({ status: 'error', error: `Server returned HTTP ${res.status}. Please try again.` }));
    if (res.status === 401 && !url.startsWith('/api/v1/auth/') && state.authStatus?.has_admin) {
      showAuthOverlay('login', 'Your session expired. Please sign in again to continue.');
    }
    return data;
  } catch (_) {
    return { status: 'error', error: 'Failed to fetch: cannot reach the CMS server.' };
  }
}

function showAuthOverlay(mode = 'login', errMsg = '') {
  const overlay = $('zcms-auth-overlay');
  if (!overlay) return;
  const isSetup = mode === 'setup';
  overlay.dataset.mode = mode;
  $('zcms-auth-title').textContent = isSetup ? 'Create Super Admin Account' : 'Sign In to ZeeML CMS';
  $('zcms-auth-subtitle').textContent = isSetup
    ? 'First-run setup: secure your dashboard with a password-hashed admin account.'
    : 'Enter your administrator credentials to continue.';
  $('zcms-auth-submit').textContent = isSetup ? 'Create Super Admin & Sign In' : 'Sign In';
  $('auth-name-wrap').classList.toggle('is-hidden', !isSetup);
  $('auth-policy-hint').classList.toggle('is-hidden', !isSetup);
  $('zcms-auth-dismiss').classList.toggle('is-hidden', !isSetup || state.authStatus.has_admin);
  const errEl = $('zcms-auth-error');
  if (errMsg) {
    errEl.textContent = errMsg;
    errEl.classList.remove('is-hidden');
  } else {
    errEl.classList.add('is-hidden');
  }
  overlay.classList.remove('is-hidden');
}

function hideAuthOverlay() {
  $('zcms-auth-overlay')?.classList.add('is-hidden');
  $('zcms-auth-error')?.classList.add('is-hidden');
  if ($('auth-password')) $('auth-password').value = '';
}

function formatEpoch(sec) {
  if (!sec) return 'Never';
  return new Date(sec * 1000).toLocaleString();
}

function renderSecurity() {
  const st = state.authStatus || {};
  const statusEl = $('zcms-admin-account-status');
  const setupBtn = $('zcms-open-setup-btn');
  const secSignoutBtn = $('zcms-security-signout-btn');
  const topSignoutBtn = $('zcms-signout-btn');
  if (st.authenticated && st.user) {
    statusEl.innerHTML = `Signed in as <strong>${escapeAttr(st.user.name)}</strong> (<code>${escapeAttr(st.user.email)}</code>) · Role: <code>${escapeAttr(st.user.role)}</code>`;
    setupBtn?.classList.add('is-hidden');
    secSignoutBtn?.classList.remove('is-hidden');
    topSignoutBtn?.classList.remove('is-hidden');
    $('zcms-change-pw-details')?.classList.remove('is-hidden');
  } else if (st.has_admin) {
    statusEl.textContent = 'Admin account configured. Sign in required for writes.';
    setupBtn?.classList.add('is-hidden');
    secSignoutBtn?.classList.add('is-hidden');
    topSignoutBtn?.classList.add('is-hidden');
    $('zcms-change-pw-details')?.classList.add('is-hidden');
  } else {
    statusEl.textContent = 'No admin account configured yet (running in open dev mode). Create a Super Admin to enforce browser login.';
    setupBtn?.classList.remove('is-hidden');
    secSignoutBtn?.classList.add('is-hidden');
    topSignoutBtn?.classList.add('is-hidden');
    $('zcms-change-pw-details')?.classList.add('is-hidden');
  }

  // Team members list (RBAC)
  const users = state.users || [];
  if ($('zcms-users-count')) $('zcms-users-count').textContent = `${users.length} user${users.length === 1 ? '' : 's'}`;
  if ($('zcms-users-list')) {
    $('zcms-users-list').innerHTML = users.map((u) => `<li class="zcms-row-between" style="cursor:default">
      <div>
        <strong>${escapeAttr(u.name)}</strong>
        <div class="zcms-muted" style="font-size:12px">${escapeAttr(u.email)}</div>
      </div>
      <div class="zcms-btn-group">
        <select data-user-role="${escapeAttr(u.email)}" aria-label="Role for ${escapeAttr(u.email)}">
          <option value="super_admin" ${u.role === 'super_admin' ? 'selected' : ''}>Super Admin</option>
          <option value="editor" ${u.role === 'editor' ? 'selected' : ''}>Editor</option>
          <option value="author" ${u.role === 'author' ? 'selected' : ''}>Author</option>
        </select>
        <button type="button" class="zcms-btn zcms-btn-danger" data-del-user="${escapeAttr(u.email)}">Remove</button>
      </div>
    </li>`).join('') || '<li class="zcms-muted">No admin users created yet.</li>';

    $('zcms-users-list').querySelectorAll('select[data-user-role]').forEach((sel) => {
      sel.addEventListener('change', async () => {
        const res = await apiJson('/api/v1/users/role', {
          method: 'POST',
          body: JSON.stringify({ email: sel.dataset.userRole, role: sel.value })
        });
        if (res.status === 'ok') {
          showToast(`Updated role for ${sel.dataset.userRole} to ${sel.value}`);
          await refreshAll();
        } else {
          showToast(res.error || 'Could not update role');
          await refreshAll();
        }
      });
    });

    $('zcms-users-list').querySelectorAll('button[data-del-user]').forEach((b) => {
      b.addEventListener('click', async () => {
        const res = await apiJson(`/api/v1/users?email=${encodeURIComponent(b.dataset.delUser)}`, { method: 'DELETE' });
        if (res.status === 'ok') {
          showToast('User removed');
          await refreshAll();
        } else {
          showToast(res.error || 'Could not remove user');
        }
      });
    });
  }

  const tokens = state.tokens || [];
  if ($('zcms-tokens-count')) $('zcms-tokens-count').textContent = `${tokens.length} token${tokens.length === 1 ? '' : 's'}`;
  if ($('zcms-tokens-list')) {
    $('zcms-tokens-list').innerHTML = tokens.map((t) => {
      const exp = t.expires_at_epoch_sec ? `Expires ${formatEpoch(t.expires_at_epoch_sec)}` : 'Never expires';
      const perms = t.scope === 'custom' ? ` (${(t.permissions || []).join(', ')})` : '';
      return `<li class="zcms-row-between" style="cursor:default">
        <div>
          <strong>${escapeAttr(t.name)}</strong> <span class="zcms-badge zcms-badge-subtle">${escapeAttr(t.scope)}</span>
          <div class="zcms-muted" style="font-size:12px"><code>${escapeAttr(t.token_prefix)}…</code> · ${escapeAttr(exp)} · Last used: ${escapeAttr(formatEpoch(t.last_used_at_epoch_sec))}${escapeAttr(perms)}</div>
          ${t.description ? `<div class="zcms-muted" style="font-size:12px">${escapeAttr(t.description)}</div>` : ''}
        </div>
        <button type="button" class="zcms-btn zcms-btn-danger" data-del-tok="${escapeAttr(t.id)}">Revoke</button>
      </li>`;
    }).join('') || '<li class="zcms-muted">No API tokens created yet.</li>';

    $('zcms-tokens-list').querySelectorAll('button[data-del-tok]').forEach((b) => {
      b.addEventListener('click', async () => {
        await apiJson(`/api/v1/tokens?id=${encodeURIComponent(b.dataset.delTok)}`, { method: 'DELETE' });
        showToast('API token revoked');
        await refreshAll();
      });
    });
  }
}

function renderWebhookHeaderDrafts() {
  const host = $('w-headers-list');
  if (!host) return;
  host.innerHTML = (state.webhookHeadersDraft || []).map((h, idx) => `
    <div class="zcms-header-row">
      <input type="text" value="${escapeAttr(h.key)}" placeholder="Header Name (e.g. X-API-Key)" data-wh-hk="${idx}">
      <input type="text" value="${escapeAttr(h.value)}" placeholder="Header Value" data-wh-hv="${idx}">
      <button type="button" class="zcms-btn zcms-btn-danger" data-wh-hdel="${idx}">×</button>
    </div>
  `).join('');
  host.querySelectorAll('[data-wh-hk]').forEach((el) => {
    el.addEventListener('input', () => { state.webhookHeadersDraft[Number(el.dataset.whHk)].key = el.value; });
  });
  host.querySelectorAll('[data-wh-hv]').forEach((el) => {
    el.addEventListener('input', () => { state.webhookHeadersDraft[Number(el.dataset.whHv)].value = el.value; });
  });
  host.querySelectorAll('[data-wh-hdel]').forEach((el) => {
    el.addEventListener('click', () => {
      state.webhookHeadersDraft.splice(Number(el.dataset.whHdel), 1);
      renderWebhookHeaderDrafts();
    });
  });
}

function escapeAttr(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function setScoreBadge(label, level = 'ok') {
  const el = $('zcms-seo-score');
  el.textContent = label;
  el.classList.remove('is-error', 'is-warning');
  if (level === 'error') el.classList.add('is-error');
  if (level === 'warning') el.classList.add('is-warning');
}

async function tryInitWasm() {
  try {
    const res = await fetch('/admin/cms_core.wasm');
    if (!res.ok) return;
    const bytes = await res.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    if (instance.exports.cms_render_and_audit && instance.exports.cms_alloc) {
      state.wasm = instance.exports;
      $('zcms-wasm-badge').textContent = 'Instant Preview';
    }
  } catch (_) {}
}

function runWasmPreview(entry, theme, layout, allEntries) {
  if (!state.wasm) return null;
  try {
    const payload = JSON.stringify({
      entry,
      theme,
      layout,
      all_entries: allEntries,
      page_templates: state.pageTemplates?.custom || [],
      schemas: state.schemas || [],
      site_url: window.location.origin,
      site_name: layout?.brand_name || 'ZeeML CMS'
    });
    const enc = new TextEncoder().encode(payload);
    const ptr = state.wasm.cms_alloc(enc.length);
    new Uint8Array(state.wasm.memory.buffer, ptr, enc.length).set(enc);
    const outLen = state.wasm.cms_render_and_audit(ptr, enc.length);
    state.wasm.cms_free(ptr, enc.length);
    if (!outLen) return null;
    const outPtr = state.wasm.cms_last_output_ptr();
    const outBytes = new Uint8Array(state.wasm.memory.buffer, outPtr, outLen);
    return JSON.parse(new TextDecoder().decode(outBytes));
  } catch (_) {
    return null;
  }
}

function defaultBlock(type) {
  switch (type) {
    case 'hero':
      return { type: 'hero', heading: 'New Section Heading', subheading: 'Supports **bold**, *italic*, and [links](/).', cta_label: null, cta_href: null, align: 'left', image_src: null, image_alt: null };
    case 'rich_text':
      return { type: 'rich_text', heading: 'Section Title', heading_level: 2, paragraphs: ['Write clear prose with **bold**, *italic*, `code`, and [internal links](/).'] };
    case 'feature_grid':
      return { type: 'feature_grid', heading: 'Key Features', columns: 3, items: [{ title: 'Feature One', description: 'Concise benefit.' }] };
    case 'pricing_table':
      return { type: 'pricing_table', heading: 'Simple Pricing', tiers: [{ name: 'Starter', price: '$0', period: '/mo', badge: 'Free', highlighted: false, features: ['Dual-Mode SSR & API', 'Built-In SEO Linter'], cta_label: 'Start Free', cta_href: '/' }] };
    case 'faq':
      return { type: 'faq', heading: 'Frequently Asked Questions', items: [{ question: 'How does this work?', answer: 'It renders cleanly in pure Rust.' }] };
    case 'comparison_table':
      return { type: 'comparison_table', heading: 'Comparison', headers: ['Feature', 'Plan A', 'Plan B'], rows: [['Speed', 'Fast', 'Standard']] };
    case 'callout':
      return { type: 'callout', tone: 'tip', title: 'Pro Tip', body: 'Use internal links to eliminate orphan pages.' };
    case 'code_block':
      return { type: 'code_block', heading: 'Quickstart Command', language: 'bash', code: 'zeeml-cms init && zeeml-cms start' };
    case 'post_list':
      return { type: 'post_list', heading: 'Latest Articles', collection: 'posts', max_items: 6 };
    case 'media_figure': {
      const firstImg = state.media?.[0];
      return {
        type: 'media_figure',
        src: firstImg?.url || '',
        alt: firstImg?.alt || 'Descriptive image alt',
        width: firstImg?.width || 1200,
        height: firstImg?.height || 628,
        caption: 'Image caption.'
      };
    }
    case 'cta_banner':
      return { type: 'cta_banner', heading: 'Ready to publish?', body: 'Ship fast pages.', button_label: 'Get Started', button_href: '/' };
    case 'audio_embed':
      return { type: 'audio_embed', title: 'Audio Edition', audio_url: null, duration_sec: null };
    case 'video_embed':
      return { type: 'video_embed', title: 'Product Walkthrough', src: '', poster: null, caption: 'Watch the 2-minute demo.' };
    case 'image_gallery':
      return { type: 'image_gallery', heading: 'Gallery', columns: 3, aspect: '4:3', items: [{ src: state.media?.find((m) => (m.media_kind || 'image') === 'image')?.url || '', alt: 'Gallery image', caption: '' }] };
    case 'file_download':
      return { type: 'file_download', title: 'Download Full Guide (PDF)', description: 'Grab the printable PDF reference.', file_url: state.media?.find((m) => m.media_kind === 'document')?.url || '', file_label: 'PDF', file_size_label: '1.2 MB' };
    case 'contact_form':
      return {
        type: 'contact_form',
        form_name: 'contact',
        heading: 'Contact Us',
        description: 'Send us a note and our team will reply soon.',
        submit_label: 'Send Message',
        success_message: 'Thank you! Your message has been received.',
        action_url: null,
        show_name: true,
        show_email: true,
        show_message: true,
        message_placeholder: 'How can we help?'
      };
    default:
      return { type: 'rich_text', heading: 'Section', heading_level: 2, paragraphs: [''] };
  }
}

function mediaOptionsHtml() {
  return '<option value="">Select media...</option>' +
    state.media.map((m) => `<option value="${escapeAttr(m.url)}" data-w="${m.width}" data-h="${m.height}" data-alt="${escapeAttr(m.alt)}">${escapeAttr(m.filename)} (${m.width}×${m.height})</option>`).join('');
}

function setDirty(dirty) {
  state.isDirty = Boolean(dirty);
  $('zcms-dirty-pill')?.classList.toggle('is-hidden', !state.isDirty);
}

function renderEntryList() {
  const list = $('zcms-entry-list');
  const q = ($('zcms-entry-search')?.value || '').trim().toLowerCase();
  const statusFilter = $('zcms-entry-filter')?.value || 'all';
  const filtered = state.entries.filter((e) => {
    if (statusFilter !== 'all' && e.status !== statusFilter) return false;
    if (q && !e.slug.toLowerCase().includes(q) && !e.seo.title.toLowerCase().includes(q)) return false;
    return true;
  });
  list.innerHTML = filtered.map((e) => {
    const sel = state.activeEntry && state.activeEntry.slug === e.slug ? 'is-selected' : '';
    return `<li class="${sel}" data-slug="${escapeAttr(e.slug)}">
      <strong>${escapeAttr(e.seo.title)}</strong>
      <div class="zcms-muted">${escapeAttr(e.slug)} · ${escapeAttr(e.status)}</div>
    </li>`;
  }).join('') || '<li class="zcms-muted">No matching entries.</li>';
  list.querySelectorAll('li[data-slug]').forEach((li) => {
    li.addEventListener('click', () => {
      if (state.isDirty && state.activeEntry?.slug !== li.dataset.slug) {
        if (!window.confirm('You have unsaved changes. Discard them and switch entries?')) return;
      }
      selectEntry(li.dataset.slug);
    });
  });

  // Keep collections datalist synced for autocomplete
  const cols = [...new Set(['pages', 'posts', 'docs', 'issues', ...state.entries.map((e) => e.collection).filter(Boolean)])];
  const dl = $('zcms-collections-list');
  if (dl) dl.innerHTML = cols.map((c) => `<option value="${escapeAttr(c)}"></option>`).join('');
}

async function loadRevisions(slug) {
  const res = await apiJson(`/api/v1/revisions?slug=${encodeURIComponent(slug)}`);
  const list = $('zcms-rev-list');
  const revs = res.revisions || [];
  list.innerHTML = revs.slice(0, 8).map((r) => `<li>
    <div class="zcms-row-between" style="margin:0">
      <span>Rev #${r.rev_id}</span>
      <button type="button" class="zcms-btn" data-rev="${r.rev_id}">Restore</button>
    </div>
  </li>`).join('') || '<li class="zcms-muted">No saved revisions yet.</li>';

  list.querySelectorAll('button[data-rev]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const out = await apiJson('/api/v1/revisions/restore', {
        method: 'POST',
        body: JSON.stringify({ rev_id: Number(btn.dataset.rev) })
      });
      if (out.status === 'ok') {
        showToast(`Restored revision #${btn.dataset.rev}`);
        await refreshAll(out.restored_slug);
      }
    });
  });
}

function syncTemplateDropdowns() {
  const all = state.pageTemplates?.all || [];
  const fTpl = $('f-template');
  if (fTpl) {
    const cur = state.activeEntry?.template_id || '';
    fTpl.innerHTML = '<option value="">Use Collection Default</option>' +
      all.map((t) => `<option value="${escapeAttr(t.id)}">${escapeAttr(t.name)}${t.is_builtin ? '' : ' (Custom)'}</option>`).join('');
    fTpl.value = cur;
  }
  const scTpl = $('sc-default-template');
  if (scTpl) {
    const cur = scTpl.value || '';
    scTpl.innerHTML = '<option value="">Standard Page (default)</option>' +
      all.map((t) => `<option value="${escapeAttr(t.id)}">${escapeAttr(t.name)}${t.is_builtin ? '' : ' (Custom)'}</option>`).join('');
    scTpl.value = cur;
  }
  const bpBtn = $('zcms-apply-tpl-blocks');
  if (bpBtn) {
    const tid = state.activeEntry?.template_id || '';
    const tpl = all.find((t) => t.id === tid);
    bpBtn.classList.toggle('is-hidden', !(tpl && Array.isArray(tpl.starter_blocks) && tpl.starter_blocks.length > 0));
  }
}

function renderPageLayouts() {
  const grid = $('zcms-page-layouts-grid');
  if (!grid) return;
  const all = state.pageTemplates?.all || [];
  grid.innerHTML = all.map((t) => `<article class="zcms-card">
    <div class="zcms-row-between" style="margin-bottom:.35rem">
      <span class="zcms-badge">${escapeAttr(t.archetype)}</span>
      <span class="zcms-badge zcms-badge-subtle">${t.is_builtin ? 'Built-in' : 'Custom'}</span>
    </div>
    <h4 style="margin:.25rem 0">${escapeAttr(t.name)}</h4>
    <p class="zcms-muted" style="font-size:12px;margin:.2rem 0 .6rem">${escapeAttr(t.description || t.id)}</p>
    <div class="zcms-muted" style="font-size:11px;margin-bottom:.5rem">Schema: <code>${escapeAttr(t.schema_type || 'default')}</code>${t.overrides?.max_width_px ? ` · ${t.overrides.max_width_px}px` : ''}</div>
    ${t.is_builtin ? '' : `<div class="zcms-btn-group">
      <button type="button" class="zcms-btn" data-edit-pt="${escapeAttr(t.id)}">Edit</button>
      <button type="button" class="zcms-btn zcms-btn-danger" data-del-pt="${escapeAttr(t.id)}">Delete</button>
    </div>`}
  </article>`).join('');

  grid.querySelectorAll('button[data-edit-pt]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tpl = (state.pageTemplates?.custom || []).find((x) => x.id === btn.dataset.editPt);
      if (!tpl) return;
      $('pt-id').value = tpl.id;
      $('pt-name').value = tpl.name;
      $('pt-desc').value = tpl.description || '';
      $('pt-archetype').value = tpl.archetype || 'standard';
      $('pt-schema').value = tpl.schema_type || '';
      $('pt-width').value = tpl.overrides?.max_width_px || '';
      $('pt-color-mode').value = tpl.overrides?.color_mode || '';
      $('pt-type-scale').value = tpl.overrides?.type_scale || '';
      $('pt-hide-header').checked = Boolean(tpl.overrides?.hide_header);
      $('pt-hide-footer').checked = Boolean(tpl.overrides?.hide_footer);
      $('pt-css').value = tpl.scoped_css || '';
      $('pt-header-html').value = tpl.wrapper_header_html || '';
      $('pt-footer-html').value = tpl.wrapper_footer_html || '';
    });
  });
  grid.querySelectorAll('button[data-del-pt]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const res = await apiJson(`/api/v1/page-templates?id=${encodeURIComponent(btn.dataset.delPt)}`, { method: 'DELETE' });
      if (res.status === 'ok') {
        showToast('Custom layout deleted', 'ok');
        await refreshAll();
      } else {
        showToast(res.error || 'Could not delete layout', 'error');
      }
    });
  });
}

function selectEntry(slug) {
  const found = state.entries.find((e) => e.slug === slug);
  if (!found) return;
  state.activeEntry = JSON.parse(JSON.stringify(found));
  state.originalSlug = found.slug;
  setDirty(false);
  $('f-slug').value = state.activeEntry.slug;
  $('f-collection').value = state.activeEntry.collection;
  $('f-status').value = state.activeEntry.status;
  $('f-title').value = state.activeEntry.seo.title;
  $('f-desc').value = state.activeEntry.seo.description;
  $('f-robots').value = state.activeEntry.seo.robots || '';
  $('f-author').value = state.activeEntry.author || '';
  $('f-tags').value = (state.activeEntry.tags || []).join(', ');
  $('f-og-image').value = state.activeEntry.seo.og_image || '';
  $('f-og-alt').value = state.activeEntry.seo.og_image_alt || '';
  if ($('f-extra-json-ld')) {
    $('f-extra-json-ld').value = state.activeEntry.seo.extra_json_ld
      ? JSON.stringify(state.activeEntry.seo.extra_json_ld, null, 2)
      : '';
  }
  $('f-excerpt').value = state.activeEntry.excerpt || '';
  if ($('f-locale')) $('f-locale').value = state.activeEntry.locale || 'en';
  if ($('f-tgroup')) $('f-tgroup').value = state.activeEntry.translation_group || '';
  if ($('f-publish-at')) $('f-publish-at').value = (state.activeEntry.publish_at || '').slice(0, 16);
  if ($('f-unpublish-at')) $('f-unpublish-at').value = (state.activeEntry.unpublish_at || '').slice(0, 16);
  syncTemplateDropdowns();
  const ov = state.activeEntry.layout_overrides || {};
  if ($('f-ov-width')) $('f-ov-width').value = ov.max_width_px || '';
  if ($('f-ov-color-mode')) $('f-ov-color-mode').value = ov.color_mode || '';
  if ($('f-ov-type-scale')) $('f-ov-type-scale').value = ov.type_scale || '';
  if ($('f-ov-schema')) $('f-ov-schema').value = ov.schema_type || '';
  if ($('f-ov-hide-header')) $('f-ov-hide-header').checked = Boolean(ov.hide_header);
  if ($('f-ov-hide-footer')) $('f-ov-hide-footer').checked = Boolean(ov.hide_footer);
  if ($('wf-stage-badge')) {
    const stg = state.activeEntry.review_stage || (state.activeEntry.status === 'published' ? 'published' : 'draft');
    $('wf-stage-badge').textContent = stg;
  }
  if ($('wf-note')) $('wf-note').value = state.activeEntry.review_note || '';
  $('f-og-picker').innerHTML = mediaOptionsHtml();
  $('zcms-editor-heading').textContent = `Editing ${state.activeEntry.slug}`;
  if ($('zcms-open-current')) $('zcms-open-current').href = state.activeEntry.slug;
  renderEntryList();
  renderCustomFieldsEditor();
  renderBlocksEditor();
  loadRevisions(state.activeEntry.slug);
  updatePreview();
}

function renderCustomFieldsEditor() {
  const card = $('zcms-custom-fields-card');
  const grid = $('zcms-custom-fields-grid');
  if (!card || !grid || !state.activeEntry) return;
  const col = ($('f-collection')?.value || state.activeEntry.collection || '').trim();
  const schema = (state.schemas || []).find((s) => s.id === col);
  if (!schema) {
    card.classList.add('is-hidden');
    return;
  }
  if (!state.activeEntry.custom_fields || typeof state.activeEntry.custom_fields !== 'object') {
    state.activeEntry.custom_fields = {};
  }
  const cf = state.activeEntry.custom_fields;
  $('zcms-custom-fields-title').textContent = `${schema.display_name} — Structured Fields`;
  $('zcms-custom-fields-badge').textContent = `${schema.fields.length} field${schema.fields.length === 1 ? '' : 's'}`;
  card.classList.remove('is-hidden');

  grid.innerHTML = schema.fields.map((f) => {
    const cond = f.condition;
    if (cond && cond.field) {
      const actual = cf[cond.field] === undefined || cf[cond.field] === null ? '' : String(cf[cond.field]);
      if (actual.toLowerCase() !== String(cond.equals || '').trim().toLowerCase()) {
        return '';
      }
    }
    const val = cf[f.name] ?? '';
    const badges = `${f.required ? ' *' : ''}${f.unique ? ' [Unique]' : ''}${f.private ? ' [Private]' : ''}${cond ? ` [If ${cond.field}=${cond.equals}]` : ''}`;
    let inputHtml = `<input type="text" data-cf="${escapeAttr(f.name)}" data-cft="${escapeAttr(f.field_type)}" value="${escapeAttr(val)}">`;
    if (f.field_type === 'long_text') {
      inputHtml = `<textarea rows="2" data-cf="${escapeAttr(f.name)}" data-cft="long_text">${escapeAttr(val)}</textarea>`;
    } else if (f.field_type === 'number') {
      inputHtml = `<input type="number" step="any" data-cf="${escapeAttr(f.name)}" data-cft="number" value="${escapeAttr(val)}">`;
    } else if (f.field_type === 'boolean') {
      inputHtml = `<input type="checkbox" data-cf="${escapeAttr(f.name)}" data-cft="boolean" ${val === true ? 'checked' : ''}>`;
    } else if (f.field_type === 'date') {
      inputHtml = `<input type="date" data-cf="${escapeAttr(f.name)}" data-cft="date" value="${escapeAttr(val)}">`;
    } else if (f.field_type === 'email') {
      inputHtml = `<input type="email" data-cf="${escapeAttr(f.name)}" data-cft="email" value="${escapeAttr(val)}">`;
    } else if (f.field_type === 'url') {
      inputHtml = `<input type="url" data-cf="${escapeAttr(f.name)}" data-cft="url" value="${escapeAttr(val)}">`;
    } else if (f.field_type === 'enum') {
      const opts = (f.enum_options || []).map((o) => `<option value="${escapeAttr(o)}" ${val === o ? 'selected' : ''}>${escapeAttr(o)}</option>`).join('');
      inputHtml = `<select data-cf="${escapeAttr(f.name)}" data-cft="enum"><option value="">Select...</option>${opts}</select>`;
    } else if (f.field_type === 'relation') {
      const targetCol = (f.relation_collection || '').trim();
      const candidates = state.entries.filter((e) => !targetCol || e.collection === targetCol);
      if (f.relation_many) {
        const chosen = Array.isArray(val) ? val : [];
        inputHtml = `<div class="zcms-check-grid" data-cf-many="${escapeAttr(f.name)}">${candidates.map((c) => `<label><input type="checkbox" value="${escapeAttr(c.slug)}" ${chosen.includes(c.slug) ? 'checked' : ''}> ${escapeAttr(c.seo.title)} (${escapeAttr(c.slug)})</label>`).join('') || '<span class="zcms-muted">No target entries yet</span>'}</div>`;
      } else {
        const opts = candidates.map((c) => `<option value="${escapeAttr(c.slug)}" ${val === c.slug ? 'selected' : ''}>${escapeAttr(c.seo.title)} (${escapeAttr(c.slug)})</option>`).join('');
        inputHtml = `<select data-cf="${escapeAttr(f.name)}" data-cft="relation"><option value="">Select related entry...</option>${opts}</select>`;
      }
    } else if (f.field_type === 'component') {
      const comp = (state.components || []).find((c) => c.id === f.component_id);
      const obj = (val && typeof val === 'object') ? val : {};
      inputHtml = comp
        ? `<div class="zcms-schema-field-row" data-cf-comp="${escapeAttr(f.name)}">${comp.fields.map((sub) => `<label>${escapeAttr(sub.label)}${sub.required ? ' *' : ''} <input type="text" data-sub-k="${escapeAttr(sub.name)}" value="${escapeAttr(obj[sub.name] ?? '')}"></label>`).join('')}</div>`
        : `<span class="zcms-muted">Component '${escapeAttr(f.component_id || '')}' not found</span>`;
    } else if (f.field_type === 'dynamic_zone') {
      const arr = Array.isArray(val) ? val : [];
      const allowed = (f.allowed_components && f.allowed_components.length) ? f.allowed_components : (state.components || []).map((c) => c.id);
      inputHtml = `<div class="zcms-schema-field-row" data-cf-dz="${escapeAttr(f.name)}">
        <div class="zcms-btn-group"><select data-dz-pick="${escapeAttr(f.name)}">${allowed.map((id) => `<option value="${escapeAttr(id)}">${escapeAttr(id)}</option>`).join('')}</select><button type="button" class="zcms-btn" data-dz-add="${escapeAttr(f.name)}">+ Add Block</button></div>
        ${arr.map((blk, i) => `<div class="zcms-row-between" style="font-size:12px"><code>${escapeAttr(blk.component)}</code><span>${escapeAttr(JSON.stringify(blk.data || {}))}</span><button type="button" class="zcms-btn zcms-btn-danger" data-dz-del="${escapeAttr(f.name)}" data-dz-i="${i}">×</button></div>`).join('') || '<span class="zcms-muted">Empty dynamic zone</span>'}
      </div>`;
    }
    return `<label class="${f.field_type === 'long_text' || f.field_type === 'component' || f.field_type === 'dynamic_zone' || (f.field_type === 'relation' && f.relation_many) ? 'zcms-span-2' : ''}">${escapeAttr(f.label)}${escapeAttr(badges)} ${inputHtml}</label>`;
  }).join('');

  grid.querySelectorAll('[data-cf-comp]').forEach((wrap) => {
    const key = wrap.dataset.cfComp;
    wrap.querySelectorAll('[data-sub-k]').forEach((inp) => {
      inp.addEventListener('input', () => {
        if (!state.activeEntry.custom_fields[key] || typeof state.activeEntry.custom_fields[key] !== 'object') {
          state.activeEntry.custom_fields[key] = {};
        }
        state.activeEntry.custom_fields[key][inp.dataset.subK] = inp.value;
        setDirty(true);
      });
    });
  });

  grid.querySelectorAll('[data-dz-add]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.dzAdd;
      const cid = grid.querySelector(`[data-dz-pick="${key}"]`)?.value;
      if (!cid) return;
      if (!Array.isArray(state.activeEntry.custom_fields[key])) state.activeEntry.custom_fields[key] = [];
      state.activeEntry.custom_fields[key].push({ component: cid, data: {} });
      setDirty(true);
      renderCustomFieldsEditor();
    });
  });
  grid.querySelectorAll('[data-dz-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.dzDel;
      const i = Number(btn.dataset.dzI);
      if (Array.isArray(state.activeEntry.custom_fields[key])) {
        state.activeEntry.custom_fields[key].splice(i, 1);
        setDirty(true);
        renderCustomFieldsEditor();
      }
    });
  });

  grid.querySelectorAll('[data-cf-many]').forEach((wrap) => {
    const key = wrap.dataset.cfMany;
    wrap.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
      cb.addEventListener('change', () => {
        state.activeEntry.custom_fields[key] = [...wrap.querySelectorAll('input[type="checkbox"]:checked')].map((x) => x.value);
        setDirty(true);
      });
    });
  });

  grid.querySelectorAll('[data-cf]').forEach((el) => {
    const evt = el.tagName === 'SELECT' || el.type === 'checkbox' ? 'change' : 'input';
    el.addEventListener(evt, () => {
      const key = el.dataset.cf;
      const ft = el.dataset.cft;
      if (ft === 'boolean') {
        state.activeEntry.custom_fields[key] = el.checked;
        setDirty(true);
        renderCustomFieldsEditor();
      } else if (ft === 'number') {
        state.activeEntry.custom_fields[key] = el.value === '' ? null : Number(el.value);
        setDirty(true);
      } else {
        state.activeEntry.custom_fields[key] = el.value;
        setDirty(true);
        if (ft === 'enum') renderCustomFieldsEditor();
      }
    });
  });
}

function renderHome() {
  if (!$('zcms-home-kpis')) return;
  const published = state.entries.filter((e) => e.status === 'published').length;
  const drafts = state.entries.filter((e) => e.status === 'draft').length;
  const score = state.siteHealth?.overall_score ?? '--';
  const hits = state.crawlerPulse?.total_crawler_hits ?? 0;
  $('zcms-home-kpis').innerHTML = [
    ['Published Pages', String(published)],
    ['Drafts', String(drafts)],
    ['Site Health', `${score}/100`],
    ['Crawler Hits', String(hits)],
    ['Media Assets', String(state.media.length)],
    ['Content Types', String(state.schemas.length)]
  ].map(([k, v]) => `<div class="zcms-kpi"><span>${k}</span><strong>${v}</strong></div>`).join('');

  const checks = [
    { done: Boolean(state.authStatus.has_admin), label: 'Secure dashboard with a Super Admin account', tab: 'security', cta: 'Setup Admin' },
    { done: Boolean(state.layout && (state.layout.brand_name !== 'ZeeML CMS' || (state.layout.nav_links || []).length > 1)), label: 'Customize site brand name & global navigation', tab: 'layout', cta: 'Edit Nav' },
    { done: state.entries.length > 1, label: 'Create and publish a second content page', tab: 'editor', cta: 'Open Editor' },
    { done: state.schemas.length > 0, label: 'Define a custom Content-Type schema', tab: 'schemas', cta: 'Build Schema' },
    { done: Boolean(state.webhooks.length > 0 || state.integrations?.ga4_id || state.integrations?.plausible_domain), label: 'Connect analytics or an outbound webhook', tab: 'integrations', cta: 'Connect' },
    { done: state.tokens.length > 0, label: 'Issue a scoped API token for headless apps', tab: 'security', cta: 'Create Token' }
  ];
  const doneCount = checks.filter((c) => c.done).length;
  $('zcms-checklist-progress').textContent = `${doneCount} / ${checks.length} complete`;
  $('zcms-home-checklist').innerHTML = checks.map((c) => `<li class="zcms-row-between" style="cursor:default">
    <span class="${c.done ? 'zcms-check-done' : 'zcms-check-todo'}">${c.done ? '✓' : '○'} ${escapeAttr(c.label)}</span>
    <button type="button" class="zcms-btn" data-jump-tab="${c.tab}">${c.cta}</button>
  </li>`).join('');

  $('zcms-home-recent').innerHTML = state.entries.slice(0, 8).map((e) => `<li class="zcms-row-between" style="cursor:default">
    <div>
      <strong>${escapeAttr(e.seo.title)}</strong>
      <div class="zcms-muted" style="font-size:12px"><code>${escapeAttr(e.slug)}</code> · ${escapeAttr(e.collection)} · ${escapeAttr(e.status)}</div>
    </div>
    <div class="zcms-btn-group">
      <button type="button" class="zcms-btn" data-home-edit="${escapeAttr(e.slug)}">Edit</button>
      <a href="${escapeAttr(e.slug)}" target="_blank" rel="noopener" class="zcms-btn zcms-btn-ghost">Open ↗</a>
    </div>
  </li>`).join('');

  $('zcms-home-checklist').querySelectorAll('button[data-jump-tab]').forEach((b) => {
    b.addEventListener('click', () => navigateTo(b.dataset.jumpTab));
  });
  $('zcms-home-recent').querySelectorAll('button[data-home-edit]').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelector('.zcms-tab[data-tab="editor"]')?.click();
      selectEntry(b.dataset.homeEdit);
    });
  });
}

function renderSchemaFieldsDraft() {
  const host = $('sc-fields-draft');
  if (!host) return;
  host.innerHTML = (state.schemaFieldsDraft || []).map((f, idx) => `
    <div class="zcms-schema-field-row" data-sf-idx="${idx}">
      <div class="zcms-theme-grid" style="grid-template-columns:1fr 1fr 1fr auto;gap:.45rem">
        <input type="text" placeholder="field_name" value="${escapeAttr(f.name)}" data-sf-k="name" aria-label="Field name">
        <input type="text" placeholder="Display Label" value="${escapeAttr(f.label)}" data-sf-k="label" aria-label="Field label">
        <select data-sf-k="field_type" aria-label="Field type">
          ${['text', 'long_text', 'number', 'boolean', 'email', 'url', 'date', 'enum', 'uid', 'relation', 'component', 'dynamic_zone'].map((t) => `<option value="${t}" ${f.field_type === t ? 'selected' : ''}>${t}</option>`).join('')}
        </select>
        <button type="button" class="zcms-btn zcms-btn-danger" data-sf-del="${idx}">×</button>
      </div>
      <div class="zcms-btn-group" style="font-size:12px">
        <label style="flex-direction:row;align-items:center;gap:.3rem"><input type="checkbox" data-sf-cb="required" ${f.required ? 'checked' : ''}> Required</label>
        <label style="flex-direction:row;align-items:center;gap:.3rem"><input type="checkbox" data-sf-cb="unique" ${f.unique ? 'checked' : ''}> Unique</label>
        <label style="flex-direction:row;align-items:center;gap:.3rem"><input type="checkbox" data-sf-cb="private" ${f.private ? 'checked' : ''}> Private (hidden from public API)</label>
      </div>
      ${f.field_type === 'enum' ? `<input type="text" placeholder="Enum options (comma-separated, e.g. free, pro, enterprise)" value="${escapeAttr((f.enum_options || []).join(', '))}" data-sf-enum="${idx}">` : ''}
      ${f.field_type === 'relation' ? `<div class="zcms-btn-group"><input type="text" style="flex:1" placeholder="Target collection (e.g. authors)" value="${escapeAttr(f.relation_collection || '')}" data-sf-relcol="${idx}"><label style="flex-direction:row;align-items:center;gap:.3rem;font-size:12px"><input type="checkbox" data-sf-cb="relation_many" ${f.relation_many ? 'checked' : ''}> Many (1:N / N:M)</label></div>` : ''}
      ${f.field_type === 'component' ? `<input type="text" placeholder="Component ID (e.g. author_bio)" value="${escapeAttr(f.component_id || '')}" data-sf-compid="${idx}">` : ''}
      ${f.field_type === 'dynamic_zone' ? `<input type="text" placeholder="Allowed component IDs (comma-separated, blank = all)" value="${escapeAttr((f.allowed_components || []).join(', '))}" data-sf-dz="${idx}">` : ''}
      <div class="zcms-btn-group" style="font-size:12px">
        <span class="zcms-muted">Show only if:</span>
        <input type="text" style="max-width:130px" placeholder="sibling_field" value="${escapeAttr(f.condition?.field || '')}" data-sf-cond-f="${idx}">
        <span>=</span>
        <input type="text" style="max-width:110px" placeholder="true" value="${escapeAttr(f.condition?.equals || '')}" data-sf-cond-v="${idx}">
      </div>
    </div>
  `).join('');

  host.querySelectorAll('[data-sf-k]').forEach((el) => {
    const evt = el.tagName === 'SELECT' ? 'change' : 'input';
    el.addEventListener(evt, () => {
      const idx = Number(el.closest('[data-sf-idx]').dataset.sfIdx);
      state.schemaFieldsDraft[idx][el.dataset.sfK] = el.value;
      if (el.dataset.sfK === 'field_type') renderSchemaFieldsDraft();
    });
  });
  host.querySelectorAll('[data-sf-cb]').forEach((el) => {
    el.addEventListener('change', () => {
      const idx = Number(el.closest('[data-sf-idx]').dataset.sfIdx);
      state.schemaFieldsDraft[idx][el.dataset.sfCb] = el.checked;
    });
  });
  host.querySelectorAll('[data-sf-enum]').forEach((el) => {
    el.addEventListener('input', () => {
      const idx = Number(el.dataset.sfEnum);
      state.schemaFieldsDraft[idx].enum_options = el.value.split(',').map((s) => s.trim()).filter(Boolean);
    });
  });
  host.querySelectorAll('[data-sf-relcol]').forEach((el) => {
    el.addEventListener('input', () => {
      const idx = Number(el.dataset.sfRelcol);
      state.schemaFieldsDraft[idx].relation_collection = el.value.trim();
    });
  });
  host.querySelectorAll('[data-sf-compid]').forEach((el) => {
    el.addEventListener('input', () => {
      state.schemaFieldsDraft[Number(el.dataset.sfCompid)].component_id = el.value.trim();
    });
  });
  host.querySelectorAll('[data-sf-dz]').forEach((el) => {
    el.addEventListener('input', () => {
      state.schemaFieldsDraft[Number(el.dataset.sfDz)].allowed_components = el.value.split(',').map((s) => s.trim()).filter(Boolean);
    });
  });
  host.querySelectorAll('[data-sf-cond-f]').forEach((el) => {
    el.addEventListener('input', () => {
      const idx = Number(el.dataset.sfCondF);
      const eq = host.querySelector(`[data-sf-cond-v="${idx}"]`)?.value.trim() || '';
      state.schemaFieldsDraft[idx].condition = el.value.trim() ? { field: el.value.trim(), equals: eq } : null;
    });
  });
  host.querySelectorAll('[data-sf-cond-v]').forEach((el) => {
    el.addEventListener('input', () => {
      const idx = Number(el.dataset.sfCondV);
      const fld = host.querySelector(`[data-sf-cond-f="${idx}"]`)?.value.trim() || '';
      state.schemaFieldsDraft[idx].condition = fld ? { field: fld, equals: el.value.trim() } : null;
    });
  });
  host.querySelectorAll('[data-sf-del]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.schemaFieldsDraft.splice(Number(btn.dataset.sfDel), 1);
      renderSchemaFieldsDraft();
    });
  });
}

function renderSchemas() {
  renderSchemaFieldsDraft();
  const list = $('zcms-schemas-list');
  if (!list) return;
  const schemas = state.schemas || [];
  if ($('zcms-schemas-count')) $('zcms-schemas-count').textContent = `${schemas.length} type${schemas.length === 1 ? '' : 's'}`;
  list.innerHTML = schemas.map((s) => `<li class="zcms-row-between" style="cursor:default">
    <div>
      <strong>${escapeAttr(s.display_name)}</strong> <code>${escapeAttr(s.id)}</code> ${s.is_single_type ? '<span class="zcms-badge zcms-badge-subtle">Single Type</span>' : ''}
      <div class="zcms-muted" style="font-size:12px">${s.fields.map((f) => `${f.name}:${f.field_type}${f.required ? '*' : ''}${f.private ? '(priv)' : ''}`).join(' · ')}</div>
    </div>
    <div class="zcms-btn-group">
      <button type="button" class="zcms-btn" data-edit-sc="${escapeAttr(s.id)}">Edit</button>
      <button type="button" class="zcms-btn zcms-btn-danger" data-del-sc="${escapeAttr(s.id)}">Delete</button>
    </div>
  </li>`).join('') || '<li class="zcms-muted">No custom content types defined yet. Create one on the left (e.g. products or authors).</li>';

  list.querySelectorAll('button[data-edit-sc]').forEach((b) => {
    b.addEventListener('click', () => {
      const sc = schemas.find((x) => x.id === b.dataset.editSc);
      if (!sc) return;
      $('sc-id').value = sc.id;
      $('sc-name').value = sc.display_name;
      $('sc-desc').value = sc.description || '';
      if ($('sc-single')) $('sc-single').checked = Boolean(sc.is_single_type);
      if ($('sc-default-template')) $('sc-default-template').value = sc.default_template_id || '';
      state.schemaFieldsDraft = JSON.parse(JSON.stringify(sc.fields || []));
      renderSchemaFieldsDraft();
    });
  });
  list.querySelectorAll('button[data-del-sc]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiJson(`/api/v1/schemas?id=${encodeURIComponent(b.dataset.delSc)}`, { method: 'DELETE' });
      showToast('Content type deleted');
      await refreshAll();
    });
  });
  renderComponents();
}

function renderComponents() {
  const host = $('comp-fields-draft');
  if (host) {
    host.innerHTML = (state.compFieldsDraft || []).map((f, idx) => `<div class="zcms-header-row">
      <input type="text" placeholder="field_name" value="${escapeAttr(f.name)}" data-cf-n="${idx}">
      <input type="text" placeholder="Label" value="${escapeAttr(f.label)}" data-cf-l="${idx}">
      <button type="button" class="zcms-btn zcms-btn-danger" data-cf-d="${idx}">×</button>
    </div>`).join('');
    host.querySelectorAll('[data-cf-n]').forEach((el) => el.addEventListener('input', () => { state.compFieldsDraft[Number(el.dataset.cfN)].name = el.value.trim().toLowerCase(); }));
    host.querySelectorAll('[data-cf-l]').forEach((el) => el.addEventListener('input', () => { state.compFieldsDraft[Number(el.dataset.cfL)].label = el.value; }));
    host.querySelectorAll('[data-cf-d]').forEach((el) => el.addEventListener('click', () => { state.compFieldsDraft.splice(Number(el.dataset.cfD), 1); renderComponents(); }));
  }
  const comps = state.components || [];
  if ($('zcms-components-count')) $('zcms-components-count').textContent = `${comps.length} component${comps.length === 1 ? '' : 's'}`;
  if ($('zcms-components-list')) {
    $('zcms-components-list').innerHTML = comps.map((c) => `<li class="zcms-row-between" style="cursor:default">
      <div><strong>${escapeAttr(c.display_name)}</strong> <code>${escapeAttr(c.id)}</code><div class="zcms-muted" style="font-size:12px">${c.fields.map((f) => escapeAttr(f.name)).join(', ')}</div></div>
      <button type="button" class="zcms-btn zcms-btn-danger" data-del-comp="${escapeAttr(c.id)}">Delete</button>
    </li>`).join('') || '<li class="zcms-muted">No reusable components defined yet.</li>';
    $('zcms-components-list').querySelectorAll('button[data-del-comp]').forEach((b) => {
      b.addEventListener('click', async () => {
        await apiJson(`/api/v1/components?id=${encodeURIComponent(b.dataset.delComp)}`, { method: 'DELETE' });
        showToast('Component deleted');
        await refreshAll();
      });
    });
  }
}

function renderCropPreview(url) {
  const canvas = $('mm-crop-canvas');
  if (!canvas || !url) return;
  const img = new Image();
  img.crossOrigin = 'anonymous';
  img.onload = () => {
    const aspect = $('mm-crop-aspect')?.value || 'free';
    let sw = img.naturalWidth, sh = img.naturalHeight, sx = 0, sy = 0;
    if (aspect === '16:9') {
      const target = 16 / 9;
      if (sw / sh > target) { const nw = Math.round(sh * target); sx = Math.round((sw - nw) / 2); sw = nw; }
      else { const nh = Math.round(sw / target); sy = Math.round((sh - nh) / 2); sh = nh; }
    } else if (aspect === '1:1') {
      const s = Math.min(sw, sh); sx = Math.round((sw - s) / 2); sy = Math.round((sh - s) / 2); sw = s; sh = s;
    } else if (aspect === '4:3') {
      const target = 4 / 3;
      if (sw / sh > target) { const nw = Math.round(sh * target); sx = Math.round((sw - nw) / 2); sw = nw; }
      else { const nh = Math.round(sw / target); sy = Math.round((sh - nh) / 2); sh = nh; }
    }
    canvas.width = sw;
    canvas.height = sh;
    canvas.getContext('2d').drawImage(img, sx, sy, sw, sh, 0, 0, sw, sh);
  };
  img.src = url;
}

function renderP3Settings() {
  const p = state.publicPolicy || {};
  if ($('pub-entries')) $('pub-entries').checked = p.entries_read !== false;
  if ($('pub-media')) $('pub-media').checked = p.media_read !== false;
  if ($('pub-theme')) $('pub-theme').checked = p.theme_layout_read !== false;
  if ($('pub-schemas')) $('pub-schemas').checked = p.schemas_read !== false;
  if ($('pub-seo')) $('pub-seo').checked = p.seo_read !== false;
  if ($('pub-forms')) $('pub-forms').checked = p.forms_submit !== false;
  const s = state.smtpConfig || {};
  if ($('smtp-host')) $('smtp-host').value = s.host || '';
  if ($('smtp-port')) $('smtp-port').value = s.port || 587;
  if ($('smtp-user')) $('smtp-user').value = s.username || '';
  if ($('smtp-from-email')) $('smtp-from-email').value = s.from_email || '';
  if ($('smtp-from-name')) $('smtp-from-name').value = s.from_name || 'ZeeML CMS';
  if ($('smtp-tls')) $('smtp-tls').checked = s.use_tls !== false;
}

function applyBranding() {
  const b = state.branding || { app_title: 'ZeeML CMS' };
  const title = b.app_title || 'ZeeML CMS';
  const isDefaultTitle = title.trim() === 'ZeeML CMS';
  const titleEl = $('zcms-brand-title');
  const pillEl = $('zcms-brand-pill');
  const ml = $('zcms-brand-logo');
  if (ml) {
    if (b.menu_logo_url) {
      ml.src = b.menu_logo_url;
      ml.classList.remove('is-hidden');
      titleEl?.classList.remove('is-hidden');
      if (titleEl) titleEl.textContent = title;
      pillEl?.classList.add('is-hidden');
    } else if (isDefaultTitle) {
      ml.src = '/admin/brand-lockup.svg';
      ml.classList.remove('is-hidden');
      titleEl?.classList.add('is-hidden');
      pillEl?.classList.remove('is-hidden');
    } else {
      ml.classList.add('is-hidden');
      titleEl?.classList.remove('is-hidden');
      if (titleEl) titleEl.textContent = title;
      pillEl?.classList.add('is-hidden');
    }
  }
  const authTitleEl = $('zcms-auth-app-title');
  const al = $('zcms-auth-logo');
  if (al) {
    if (b.auth_logo_url) {
      al.src = b.auth_logo_url;
      al.classList.remove('is-hidden');
      authTitleEl?.classList.toggle('is-hidden', isDefaultTitle);
      if (authTitleEl) authTitleEl.textContent = title;
    } else if (isDefaultTitle) {
      al.src = '/admin/brand-lockup.svg';
      al.classList.remove('is-hidden');
      authTitleEl?.classList.add('is-hidden');
    } else {
      al.classList.add('is-hidden');
      authTitleEl?.classList.remove('is-hidden');
      if (authTitleEl) authTitleEl.textContent = title;
    }
  }
  if ($('wl-title')) $('wl-title').value = title;
  if ($('wl-menu-logo')) $('wl-menu-logo').value = b.menu_logo_url || '';
  if ($('wl-auth-logo')) $('wl-auth-logo').value = b.auth_logo_url || '';
}

function renderGovernance() {
  applyBranding();
  const trs = state.transferTokens || [];
  if ($('zcms-tr-list')) {
    $('zcms-tr-list').innerHTML = trs.map((t) => `<li class="zcms-row-between" style="cursor:default">
      <div>
        <strong>${escapeAttr(t.name)}</strong> <span class="zcms-badge zcms-badge-subtle">${escapeAttr(t.scope)}</span>
        <div class="zcms-muted" style="font-size:12px"><code>${escapeAttr(t.token_prefix)}…</code> · Last used: ${escapeAttr(formatEpoch(t.last_used_at_epoch_sec))}</div>
      </div>
      <button type="button" class="zcms-btn zcms-btn-danger" data-del-tr="${escapeAttr(t.id)}">Revoke</button>
    </li>`).join('') || '<li class="zcms-muted">No transfer tokens created yet.</li>';
    $('zcms-tr-list').querySelectorAll('button[data-del-tr]').forEach((b) => {
      b.addEventListener('click', async () => {
        await apiJson(`/api/v1/transfer-tokens?id=${encodeURIComponent(b.dataset.delTr)}`, { method: 'DELETE' });
        showToast('Transfer token revoked');
        await refreshAll();
      });
    });
  }
  const q = ($('al-search')?.value || '').trim().toLowerCase();
  const logs = (state.auditLogs || []).filter((l) => !q || `${l.actor} ${l.action} ${l.target} ${l.details}`.toLowerCase().includes(q));
  if ($('zcms-audit-logs-body')) {
    $('zcms-audit-logs-body').innerHTML = logs.slice(0, 80).map((l) => `<tr>
      <td class="zcms-muted" style="font-size:12px">${escapeAttr(formatEpoch(l.created_at_epoch_sec))}</td>
      <td><strong>${escapeAttr(l.actor)}</strong></td>
      <td><code>${escapeAttr(l.role)}</code></td>
      <td><span class="zcms-badge zcms-badge-subtle">${escapeAttr(l.action)}</span></td>
      <td><code>${escapeAttr(l.target)}</code></td>
      <td class="zcms-muted" style="font-size:12px">${escapeAttr(l.details)}</td>
    </tr>`).join('') || '<tr><td colspan="6" class="zcms-muted">No audit events recorded yet.</td></tr>';
  }
}

function renderContentTable() {
  const tbody = $('cm-table-body');
  if (!tbody) return;
  const cols = Array.from(new Set(['pages', 'posts', ...state.entries.map((e) => e.collection), ...state.schemas.map((s) => s.id)])).sort();
  const locales = Array.from(new Set(['en', ...state.entries.map((e) => e.locale || 'en')])).sort();
  const colSel = $('cm-col-filter');
  if (colSel) {
    const prev = colSel.value || 'all';
    colSel.innerHTML = '<option value="all">All Collections</option>' + cols.map((c) => `<option value="${escapeAttr(c)}" ${prev === c ? 'selected' : ''}>${escapeAttr(c)}</option>`).join('');
  }
  const locSel = $('cm-locale-filter');
  if (locSel) {
    const prev = locSel.value || 'all';
    locSel.innerHTML = '<option value="all">All Locales</option>' + locales.map((l) => `<option value="${escapeAttr(l)}" ${prev === l ? 'selected' : ''}>${escapeAttr(l)}</option>`).join('');
  }

  const q = ($('cm-search')?.value || '').trim().toLowerCase();
  const colF = colSel?.value || 'all';
  const stF = $('cm-status-filter')?.value || 'all';
  const locF = locSel?.value || 'all';
  const sortBy = $('cm-sort')?.value || 'updated_desc';
  const pageSize = Number($('cm-page-size')?.value || 25);

  let rows = state.entries.filter((e) => {
    if (colF !== 'all' && e.collection !== colF) return false;
    if (stF !== 'all' && e.status !== stF) return false;
    if (locF !== 'all' && (e.locale || 'en') !== locF) return false;
    if (q && !e.slug.toLowerCase().includes(q) && !e.seo.title.toLowerCase().includes(q) && !(e.tags || []).join(' ').toLowerCase().includes(q)) return false;
    return true;
  });

  if (sortBy === 'title_asc') rows.sort((a, b) => a.seo.title.localeCompare(b.seo.title));
  else if (sortBy === 'slug_asc') rows.sort((a, b) => a.slug.localeCompare(b.slug));
  else rows.sort((a, b) => (b.updated_at || '').localeCompare(a.updated_at || ''));

  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  if (state.cmPage > totalPages) state.cmPage = totalPages;
  const start = (state.cmPage - 1) * pageSize;
  const pageRows = rows.slice(start, start + pageSize);

  Object.entries(state.cmVisibleCols).forEach(([k, vis]) => {
    const th = document.querySelector(`[data-cm-th="${k}"]`);
    if (th) th.classList.toggle('is-hidden', !vis);
  });

  tbody.innerHTML = pageRows.map((e) => {
    const sched = e.publish_at ? `Pub: ${e.publish_at.slice(0, 16)}` : (e.unpublish_at ? `Unpub: ${e.unpublish_at.slice(0, 16)}` : '—');
    const checked = state.cmSelected.has(e.slug) ? 'checked' : '';
    return `<tr>
      <td><input type="checkbox" data-cm-chk="${escapeAttr(e.slug)}" ${checked} aria-label="Select ${escapeAttr(e.slug)}"></td>
      <td><code>${escapeAttr(e.slug)}</code></td>
      <td><strong>${escapeAttr(e.seo.title)}</strong>${e.translation_group ? ` <span class="zcms-badge zcms-badge-subtle">i18n:${escapeAttr(e.translation_group)}</span>` : ''}</td>
      <td class="${state.cmVisibleCols.collection ? '' : 'is-hidden'}">${escapeAttr(e.collection)}</td>
      <td class="${state.cmVisibleCols.locale ? '' : 'is-hidden'}"><code>${escapeAttr(e.locale || 'en')}</code></td>
      <td class="${state.cmVisibleCols.status ? '' : 'is-hidden'}"><span class="zcms-badge ${e.status === 'published' ? 'zcms-badge-ok' : 'zcms-badge-subtle'}">${escapeAttr(e.status)}</span></td>
      <td class="${state.cmVisibleCols.schedule ? '' : 'is-hidden'} zcms-muted" style="font-size:12px">${escapeAttr(sched)}</td>
      <td class="${state.cmVisibleCols.updated ? '' : 'is-hidden'} zcms-muted" style="font-size:12px">${escapeAttr((e.updated_at || '').slice(0, 16).replace('T', ' '))}</td>
      <td><div class="zcms-btn-group">
        <button type="button" class="zcms-btn" data-cm-edit="${escapeAttr(e.slug)}">Edit</button>
        <a href="${escapeAttr(e.slug)}" target="_blank" rel="noopener" class="zcms-btn zcms-btn-ghost">↗</a>
      </div></td>
    </tr>`;
  }).join('') || '<tr><td colspan="9" class="zcms-muted">No entries match current filters.</td></tr>';

  $('cm-page-info').textContent = `Showing ${pageRows.length} of ${rows.length} entries (Page ${state.cmPage} / ${totalPages})`;
  $('cm-prev-page').disabled = state.cmPage <= 1;
  $('cm-next-page').disabled = state.cmPage >= totalPages;

  const updateBulkBar = () => {
    const n = state.cmSelected.size;
    $('cm-bulk-bar')?.classList.toggle('is-hidden', n === 0);
    if ($('cm-selected-count')) $('cm-selected-count').textContent = `${n} selected`;
  };
  updateBulkBar();

  tbody.querySelectorAll('input[data-cm-chk]').forEach((cb) => {
    cb.addEventListener('change', () => {
      if (cb.checked) state.cmSelected.add(cb.dataset.cmChk);
      else state.cmSelected.delete(cb.dataset.cmChk);
      updateBulkBar();
    });
  });
  tbody.querySelectorAll('button[data-cm-edit]').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelector('.zcms-tab[data-tab="editor"]')?.click();
      selectEntry(b.dataset.cmEdit);
    });
  });
}

function renderAiBarHtml(fieldKey, subIdx = null) {
  if (!state.aiStatus?.ai?.reachable) return '';
  const subAttr = subIdx === null ? '' : ` data-ai-sub="${subIdx}"`;
  return `<div class="zcms-ai-bar" data-ai-field="${escapeAttr(fieldKey)}"${subAttr}>
    <button type="button" class="zcms-btn" data-ai-act="grammar">Fix Grammar</button>
    <select data-ai-mode aria-label="Rewrite style">
      <option value="clear">Clear</option>
      <option value="concise">Concise</option>
      <option value="natural">Natural</option>
      <option value="formal">Formal</option>
    </select>
    <button type="button" class="zcms-btn" data-ai-act="rewrite">Rewrite</button>
  </div>
  <div class="zcms-ai-diff-slot" data-ai-diff-for="${escapeAttr(fieldKey)}"${subAttr}></div>`;
}

function renderTtsPanelHtml() {
  if (!state.aiStatus?.tts?.reachable) return '';
  const voices = state.aiStatus.tts.voices || [];
  const opts = voices.map((v) => `<option value="${escapeAttr(v.id)}">${escapeAttr(v.label)}</option>`).join('');
  return `<div class="zcms-ai-tts-panel">
    <strong style="font-size:12.5px">Generate Audio Narration from Page</strong>
    <div class="zcms-ai-bar" style="margin-top:0">
      <select data-tts-voice aria-label="Narration voice" style="flex:1;min-width:190px">${opts}</select>
      <select data-tts-speed aria-label="Narration speed">
        <option value="0.85">0.85x</option>
        <option value="1.0" selected>1.0x</option>
        <option value="1.15">1.15x</option>
      </select>
      <button type="button" class="zcms-btn zcms-btn-primary" data-ai-act="tts">Generate Audio</button>
    </div>
  </div>`;
}

function renderAiDiffHtml(tokens, original, revised, changed) {
  if (!changed) {
    return `<div class="zcms-ai-diff-box">
      <span class="zcms-muted">No changes suggested — your text already reads cleanly.</span>
      <div class="zcms-btn-group"><button type="button" class="zcms-btn" data-diff-act="dismiss">Dismiss</button></div>
    </div>`;
  }
  const safeBody = (tokens && tokens.length)
    ? tokens.map((t) => {
      const txt = escapeAttr(t.text);
      if (t.op === 'del') return `<del>${txt}</del>`;
      if (t.op === 'ins') return `<ins>${txt}</ins>`;
      return `<span>${txt}</span>`;
    }).join(' ')
    : `<del>${escapeAttr(original)}</del> <ins>${escapeAttr(revised)}</ins>`;
  return `<div class="zcms-ai-diff-box">
    <div>${safeBody}</div>
    <div class="zcms-btn-group">
      <button type="button" class="zcms-btn zcms-btn-primary" data-diff-act="apply">Apply Change</button>
      <button type="button" class="zcms-btn" data-diff-act="dismiss">Dismiss</button>
    </div>
  </div>`;
}

function syncAiVisibility() {
  const detectCard = $('zcms-ai-detect-card');
  if (detectCard) {
    const show = state.previewMode === 'audit' && Boolean(state.aiStatus?.ai?.reachable);
    detectCard.classList.toggle('is-hidden', !show);
  }
  renderAiStatusCard();
}

function renderAiStatusCard() {
  const writingBadge = $('zcms-ai-writing-badge');
  const ttsBadge = $('zcms-ai-tts-badge');
  const setBadge = (el, info) => {
    if (!el) return;
    el.classList.remove('zcms-badge-ok', 'zcms-badge-warn', 'zcms-badge-subtle');
    if (info?.reachable) {
      el.textContent = 'Connected';
      el.classList.add('zcms-badge-ok');
    } else if (info?.configured) {
      el.textContent = 'Offline';
      el.classList.add('zcms-badge-warn');
    } else {
      el.textContent = 'Not Configured';
      el.classList.add('zcms-badge-subtle');
    }
  };
  setBadge(writingBadge, state.aiStatus?.ai);
  setBadge(ttsBadge, state.aiStatus?.tts);
}

async function loadAiStatus(rerenderBlocks = false) {
  try {
    const res = await apiJson('/api/v1/ai/status');
    if (res && res.status === 'ok') {
      state.aiStatus = {
        ai: res.ai || { configured: false, reachable: false, tools: [] },
        tts: res.tts || { configured: false, reachable: false, voices: [] }
      };
    }
  } catch (_) {
    // Fail-open: never break Admin Studio if assistant status cannot be reached
  }
  syncAiVisibility();
  if (rerenderBlocks && state.activeEntry) renderBlocksEditor();
}

async function runAiDetect() {
  if (!state.activeEntry) return;
  const btn = $('zcms-ai-detect-btn');
  const out = $('zcms-ai-detect-result');
  if (!btn || !out) return;
  btn.disabled = true;
  const prevLabel = btn.textContent;
  btn.textContent = 'Scanning...';
  out.innerHTML = '<div class="zcms-muted">Analyzing page phrasing...</div>';
  try {
    const res = await apiJson('/api/v1/ai/detect', {
      method: 'POST',
      body: JSON.stringify({ blocks: state.activeEntry.blocks || [] })
    });
    if (res.status !== 'ok') {
      out.innerHTML = `<div class="zcms-issue is-error">${escapeAttr(res.error || 'Could not run originality check.')}</div>`;
      return;
    }
    const aiPct = Number(res.ai_probability || 0).toFixed(1);
    const humanPct = Number(res.human_probability || 0).toFixed(1);
    const badgeCls = res.ai_probability >= 65 ? 'zcms-badge-warn' : 'zcms-badge-ok';
    const flagged = (res.sentences || []).filter((s) => s.flagged);
    const flaggedHtml = flagged.length
      ? `<div class="zcms-muted" style="margin-top:.2rem"><strong>Sentences to review (${flagged.length}):</strong></div>` +
        flagged.slice(0, 6).map((s) => `<div class="zcms-issue is-warning">${escapeAttr(s.text)} <span class="zcms-muted">(${Number(s.ai_probability).toFixed(0)}%)</span></div>`).join('')
      : '<div class="zcms-muted">No individual sentences flagged.</div>';
    out.innerHTML = `<div class="zcms-row-between">
      <span class="zcms-badge ${badgeCls}">${escapeAttr(res.verdict)}</span>
      <span><strong>${humanPct}%</strong> natural · <strong>${aiPct}%</strong> automated</span>
    </div>
    ${res.summary ? `<div class="zcms-muted">${escapeAttr(res.summary)}</div>` : ''}
    ${flaggedHtml}`;
  } catch (err) {
    out.innerHTML = `<div class="zcms-issue is-error">${escapeAttr(err.message || 'Originality check unavailable.')}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = prevLabel;
  }
}

function renderBlockFieldsHtml(b) {
  if (b.type === 'hero') {
    return `
      <label>Heading (H1) <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
      <label>Subheading (inline Markdown supported) <textarea data-k="subheading" rows="2">${escapeAttr(b.subheading)}</textarea></label>
      ${renderAiBarHtml('subheading')}
      <div class="zcms-meta-grid">
        <label>Alignment <select data-k="align"><option value="left" ${b.align !== 'center' ? 'selected' : ''}>Left</option><option value="center" ${b.align === 'center' ? 'selected' : ''}>Centered</option></select></label>
        <label>CTA Label <input data-k="cta_label" value="${escapeAttr(b.cta_label || '')}"></label>
        <label>CTA Link <input data-k="cta_href" value="${escapeAttr(b.cta_href || '')}"></label>
      </div>
      <div class="zcms-meta-grid">
        <label>Split Image URL <input data-k="image_src" value="${escapeAttr(b.image_src || '')}"></label>
        <label>Pick Media <select data-pick="hero_img">${mediaOptionsHtml()}</select></label>
        <label>Split Image Alt <input data-k="image_alt" value="${escapeAttr(b.image_alt || '')}"></label>
      </div>`;
  }
  if (b.type === 'rich_text') {
    return `
      <div class="zcms-meta-grid">
        <label style="grid-column:span 2">Section Heading <input data-k="heading" value="${escapeAttr(b.heading || '')}"></label>
        <label>Level <select data-k="heading_level"><option value="2" ${b.heading_level === 2 ? 'selected' : ''}>H2</option><option value="3" ${b.heading_level === 3 ? 'selected' : ''}>H3</option><option value="4" ${b.heading_level === 4 ? 'selected' : ''}>H4</option></select></label>
      </div>
      <label>Paragraphs (blank line separates paragraphs; supports **bold**, *italic*, \`code\`, [links](/slug), - bullets, &gt; quotes)
        <textarea data-k="paragraphs" rows="4">${escapeAttr((b.paragraphs || []).join('\n\n'))}</textarea>
      </label>
      ${renderAiBarHtml('paragraphs')}`;
  }
  if (b.type === 'feature_grid') {
    const itemsHtml = (b.items || []).map((it, ii) => `<div class="zcms-subcard" data-sub="${ii}">
      <div class="zcms-meta-grid">
        <label>Title <input data-subk="title" value="${escapeAttr(it.title)}"></label>
        <label style="grid-column:span 2">Description <input data-subk="description" value="${escapeAttr(it.description)}"></label>
      </div>
      <button type="button" class="zcms-btn zcms-btn-danger" data-subact="rm-item">Remove</button>
    </div>`).join('');
    return `
      <div class="zcms-meta-grid">
        <label style="grid-column:span 2">Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
        <label>Columns <select data-k="columns"><option value="2" ${b.columns === 2 ? 'selected' : ''}>2 Columns</option><option value="3" ${!b.columns || b.columns === 3 ? 'selected' : ''}>3 Columns</option><option value="4" ${b.columns === 4 ? 'selected' : ''}>4 Columns</option></select></label>
      </div>
      ${itemsHtml}
      <button type="button" class="zcms-btn" data-subact="add-feature">+ Add Feature</button>`;
  }
  if (b.type === 'faq') {
    const itemsHtml = (b.items || []).map((it, ii) => `<div class="zcms-subcard" data-sub="${ii}">
      <label>Question <input data-subk="question" value="${escapeAttr(it.question)}"></label>
      <label>Answer <textarea data-subk="answer" rows="2">${escapeAttr(it.answer)}</textarea></label>
      ${renderAiBarHtml('answer', ii)}
      <button type="button" class="zcms-btn zcms-btn-danger" data-subact="rm-item">Remove</button>
    </div>`).join('');
    return `
      <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
      ${itemsHtml}
      <button type="button" class="zcms-btn" data-subact="add-faq">+ Add Question</button>`;
  }
  if (b.type === 'comparison_table') {
    const rowsHtml = (b.rows || []).map((row, ri) => `<div class="zcms-row-between" data-sub="${ri}">
      <input style="flex:1" data-subk="row" value="${escapeAttr(row.join(' | '))}" placeholder="Cell 1 | Cell 2 | Cell 3">
      <button type="button" class="zcms-btn zcms-btn-danger" data-subact="rm-row">✕</button>
    </div>`).join('');
    return `
      <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
      <label>Column Headers (pipe-separated) <input data-k="headers" value="${escapeAttr((b.headers || []).join(' | '))}"></label>
      ${rowsHtml}
      <button type="button" class="zcms-btn" data-subact="add-row">+ Add Row</button>`;
  }
  if (b.type === 'pricing_table') {
    const tiersHtml = (b.tiers || []).map((t, ti) => `<div class="zcms-subcard" data-sub="${ti}">
      <div class="zcms-meta-grid">
        <label>Tier Name <input data-subk="name" value="${escapeAttr(t.name)}"></label>
        <label>Price <input data-subk="price" value="${escapeAttr(t.price)}"></label>
        <label>Period <input data-subk="period" value="${escapeAttr(t.period || '')}"></label>
        <label>Badge <input data-subk="badge" value="${escapeAttr(t.badge || '')}"></label>
        <label>CTA Label <input data-subk="cta_label" value="${escapeAttr(t.cta_label || '')}"></label>
        <label>CTA Link <input data-subk="cta_href" value="${escapeAttr(t.cta_href || '')}"></label>
      </div>
      <label>Features (one per line) <textarea data-subk="features" rows="3">${escapeAttr((t.features || []).join('\n'))}</textarea></label>
      <div class="zcms-row-between" style="margin-top:.35rem">
        <label style="flex-direction:row;align-items:center"><input type="checkbox" data-subk="highlighted" ${t.highlighted ? 'checked' : ''}> Highlight Tier</label>
        <button type="button" class="zcms-btn zcms-btn-danger" data-subact="rm-tier">Remove Tier</button>
      </div>
    </div>`).join('');
    return `
      <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
      ${tiersHtml}
      <button type="button" class="zcms-btn" data-subact="add-tier">+ Add Pricing Tier</button>`;
  }
  if (b.type === 'callout') {
    return `
      <div class="zcms-meta-grid">
        <label>Tone <select data-k="tone"><option value="info" ${b.tone === 'info' ? 'selected' : ''}>Info</option><option value="tip" ${b.tone === 'tip' ? 'selected' : ''}>Tip</option><option value="warning" ${b.tone === 'warning' ? 'selected' : ''}>Warning</option></select></label>
        <label style="grid-column:span 2">Title <input data-k="title" value="${escapeAttr(b.title)}"></label>
      </div>
      <label>Body <textarea data-k="body" rows="2">${escapeAttr(b.body)}</textarea></label>
      ${renderAiBarHtml('body')}`;
  }
  if (b.type === 'code_block') {
    return `
      <div class="zcms-meta-grid">
        <label style="grid-column:span 2">Heading <input data-k="heading" value="${escapeAttr(b.heading || '')}"></label>
        <label>Language <input data-k="language" value="${escapeAttr(b.language)}"></label>
      </div>
      <label>Code <textarea data-k="code" rows="4" style="font-family:monospace">${escapeAttr(b.code)}</textarea></label>`;
  }
  if (b.type === 'post_list') {
    return `
      <div class="zcms-meta-grid">
        <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
        <label>Collection (* for all) <input data-k="collection" list="zcms-collections-list" value="${escapeAttr(b.collection)}"></label>
        <label>Max Items <input type="number" data-k="max_items" value="${b.max_items || 6}" min="1" max="50"></label>
      </div>`;
  }
  if (b.type === 'media_figure') {
    return `
      <label>Pick from Media Library <select data-pick="figure_img">${mediaOptionsHtml()}</select></label>
      <label>Image URL <input data-k="src" value="${escapeAttr(b.src)}" placeholder="Upload an image in Media tab or paste /media/..."></label>
      <label>Alt Text <input data-k="alt" value="${escapeAttr(b.alt)}"></label>
      <label>Caption <input data-k="caption" value="${escapeAttr(b.caption)}"></label>
      <div class="zcms-btn-group">
        <label>Width <input type="number" data-k="width" value="${b.width}"></label>
        <label>Height <input type="number" data-k="height" value="${b.height}"></label>
      </div>`;
  }
  if (b.type === 'cta_banner') {
    return `
      <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
      <label>Body <textarea data-k="body" rows="2">${escapeAttr(b.body)}</textarea></label>
      <div class="zcms-meta-grid">
        <label>Button Label <input data-k="button_label" value="${escapeAttr(b.button_label)}"></label>
        <label style="grid-column:span 2">Button Link <input data-k="button_href" value="${escapeAttr(b.button_href)}"></label>
      </div>`;
  }
  if (b.type === 'video_embed') {
    return `
      <label>Section Title <input data-k="title" value="${escapeAttr(b.title)}"></label>
      <label>Video URL (MP4/WebM from Media Library, or YouTube/Vimeo link) <input data-k="src" value="${escapeAttr(b.src)}" placeholder="/media/demo.mp4 or https://youtu.be/..."></label>
      <label>Poster Image URL (optional, for MP4/WebM) <input data-k="poster" value="${escapeAttr(b.poster || '')}"></label>
      <label>Caption <input data-k="caption" value="${escapeAttr(b.caption || '')}"></label>`;
  }
  if (b.type === 'image_gallery') {
    return `
      <div class="zcms-meta-grid">
        <label>Heading <input data-k="heading" value="${escapeAttr(b.heading)}"></label>
        <label>Columns <select data-k="columns"><option value="2" ${b.columns == 2 ? 'selected' : ''}>2 Columns</option><option value="3" ${b.columns != 2 && b.columns != 4 ? 'selected' : ''}>3 Columns</option><option value="4" ${b.columns == 4 ? 'selected' : ''}>4 Columns</option></select></label>
        <label>Shape <select data-k="aspect"><option value="4:3" ${b.aspect === '4:3' ? 'selected' : ''}>4:3</option><option value="16:9" ${b.aspect === '16:9' ? 'selected' : ''}>16:9</option><option value="1:1" ${b.aspect === '1:1' ? 'selected' : ''}>1:1</option><option value="auto" ${b.aspect === 'auto' ? 'selected' : ''}>Auto</option></select></label>
      </div>
      <label>Images (one per line: <code>/media/img.png | Alt text | Optional caption</code>)
        <textarea data-k="gallery_lines" rows="4">${escapeAttr((b.items || []).map((it) => `${it.src} | ${it.alt} | ${it.caption || ''}`).join('\n'))}</textarea>
      </label>`;
  }
  if (b.type === 'file_download') {
    return `
      <label>Card Title <input data-k="title" value="${escapeAttr(b.title)}"></label>
      <label>Description <input data-k="description" value="${escapeAttr(b.description || '')}"></label>
      <div class="zcms-meta-grid">
        <label>File URL <input data-k="file_url" value="${escapeAttr(b.file_url)}" placeholder="/media/guide.pdf"></label>
        <label>Badge Label <input data-k="file_label" value="${escapeAttr(b.file_label || 'PDF')}"></label>
        <label>File Size <input data-k="file_size_label" value="${escapeAttr(b.file_size_label || '')}" placeholder="1.4 MB"></label>
      </div>`;
  }
  if (b.type === 'contact_form') {
    return `
      <div class="zcms-meta-grid">
        <label>Heading <input data-k="heading" value="${escapeAttr(b.heading || 'Contact Us')}"></label>
        <label>Form ID <input data-k="form_name" value="${escapeAttr(b.form_name || 'contact')}" placeholder="contact"></label>
        <label>Submit Button Label <input data-k="submit_label" value="${escapeAttr(b.submit_label || 'Send Message')}"></label>
      </div>
      <label>Description <input data-k="description" value="${escapeAttr(b.description || '')}" placeholder="Optional intro copy"></label>
      <div class="zcms-meta-grid">
        <label>Success Message <input data-k="success_message" value="${escapeAttr(b.success_message || 'Thank you! Your message has been received.')}"></label>
        <label>Custom Action URL (Optional, for static export) <input data-k="action_url" value="${escapeAttr(b.action_url || '')}" placeholder="/api/v1/forms/submit"></label>
        <label>Message Placeholder <input data-k="message_placeholder" value="${escapeAttr(b.message_placeholder || '')}" placeholder="How can we help?"></label>
      </div>
      <div style="display:flex;gap:1rem;flex-wrap:wrap;margin-top:.35rem">
        <label style="display:inline-flex;align-items:center;gap:.35rem"><input type="checkbox" data-k="show_name" ${b.show_name !== false ? 'checked' : ''}> Name field</label>
        <label style="display:inline-flex;align-items:center;gap:.35rem"><input type="checkbox" data-k="show_email" ${b.show_email !== false ? 'checked' : ''}> Email field</label>
        <label style="display:inline-flex;align-items:center;gap:.35rem"><input type="checkbox" data-k="show_message" ${b.show_message !== false ? 'checked' : ''}> Message field</label>
      </div>`;
  }
  if (b.type === 'audio_embed') {
    return `
      <label>Audio Title <input data-k="title" value="${escapeAttr(b.title)}"></label>
      <label>Audio URL (MP3/Opus/WAV — renders player once set) <input data-k="audio_url" value="${escapeAttr(b.audio_url || '')}" placeholder="https://example.com/audio.mp3 or /media/..."></label>
      ${renderTtsPanelHtml()}`;
  }
  return '';
}

function renderBlocksEditor() {
  const box = $('zcms-blocks-container');
  const blocks = state.activeEntry?.blocks || [];
  box.innerHTML = blocks.map((b, i) => `
    <div class="zcms-block-card" data-idx="${i}">
      <div class="zcms-block-head">
        <span>#${i + 1} · ${b.type}</span>
        <div class="zcms-btn-group">
          <button type="button" class="zcms-btn" data-act="up">↑</button>
          <button type="button" class="zcms-btn" data-act="down">↓</button>
          <button type="button" class="zcms-btn zcms-btn-danger" data-act="remove">✕</button>
        </div>
      </div>
      <div class="zcms-block-fields">
        ${renderBlockFieldsHtml(b)}
        <details style="margin-top:.35rem">
          <summary class="zcms-muted" style="cursor:pointer;font-size:11px">Advanced JSON</summary>
          <textarea data-k="_json" aria-label="Raw block JSON" rows="4" style="width:100%;margin-top:.35rem;font-family:monospace;font-size:12px">${escapeAttr(JSON.stringify(b, null, 2))}</textarea>
        </details>
      </div>
    </div>`).join('');

  box.querySelectorAll('.zcms-block-card').forEach((card) => {
    const idx = Number(card.dataset.idx);
    const blk = state.activeEntry.blocks[idx];

    card.querySelectorAll('button[data-act]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const arr = state.activeEntry.blocks;
        if (btn.dataset.act === 'remove') arr.splice(idx, 1);
        if (btn.dataset.act === 'up' && idx > 0) [arr[idx - 1], arr[idx]] = [arr[idx], arr[idx - 1]];
        if (btn.dataset.act === 'down' && idx < arr.length - 1) [arr[idx + 1], arr[idx]] = [arr[idx], arr[idx + 1]];
        setDirty(true);
        renderBlocksEditor();
        updatePreview();
      });
    });

    card.querySelectorAll('select[data-pick]').forEach((sel) => {
      sel.addEventListener('change', () => {
        const opt = sel.selectedOptions[0];
        if (!opt || !opt.value) return;
        if (sel.dataset.pick === 'figure_img') {
          blk.src = opt.value;
          blk.width = Number(opt.dataset.w) || 1200;
          blk.height = Number(opt.dataset.h) || 628;
          if (opt.dataset.alt) blk.alt = opt.dataset.alt;
        } else if (sel.dataset.pick === 'hero_img') {
          blk.image_src = opt.value;
          if (opt.dataset.alt) blk.image_alt = opt.dataset.alt;
        }
        renderBlocksEditor();
        updatePreview();
      });
    });

    card.querySelectorAll('button[data-subact]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const act = btn.dataset.subact;
        const subIdx = Number(btn.closest('[data-sub]')?.dataset.sub);
        if (act === 'add-feature') blk.items.push({ title: 'New Feature', description: 'Short explanation.' });
        if (act === 'add-faq') blk.items.push({ question: 'New Question?', answer: 'Clear answer.' });
        if (act === 'rm-item') blk.items.splice(subIdx, 1);
        if (act === 'add-row') blk.rows.push(blk.headers.map(() => 'Value'));
        if (act === 'rm-row') blk.rows.splice(subIdx, 1);
        if (act === 'add-tier') blk.tiers.push({ name: 'Pro', price: '$29', period: '/mo', badge: 'Popular', highlighted: true, features: ['Everything in Starter'], cta_label: 'Choose Pro', cta_href: '/' });
        if (act === 'rm-tier') blk.tiers.splice(subIdx, 1);
        renderBlocksEditor();
        updatePreview();
      });
    });

    card.querySelectorAll('[data-subk]').forEach((inp) => {
      const handler = () => {
        const subIdx = Number(inp.closest('[data-sub]').dataset.sub);
        const k = inp.dataset.subk;
        if (k === 'row') {
          blk.rows[subIdx] = inp.value.split('|').map((s) => s.trim());
        } else if (blk.type === 'pricing_table') {
          if (k === 'features') blk.tiers[subIdx].features = inp.value.split('\n').map((s) => s.trim()).filter(Boolean);
          else if (k === 'highlighted') blk.tiers[subIdx].highlighted = inp.checked;
          else if ((k === 'badge' || k === 'cta_label' || k === 'cta_href') && !inp.value.trim()) blk.tiers[subIdx][k] = null;
          else blk.tiers[subIdx][k] = inp.value;
        } else {
          blk.items[subIdx][k] = inp.value;
        }
        updatePreview();
      };
      inp.addEventListener(inp.type === 'checkbox' ? 'change' : 'input', handler);
    });

    card.querySelectorAll('input[data-k], textarea[data-k], select[data-k]').forEach((inp) => {
      const handler = () => {
        const key = inp.dataset.k;
        if (key === '_json') {
          try {
            state.activeEntry.blocks[idx] = JSON.parse(inp.value);
          } catch (err) {
            setScoreBadge('Invalid JSON', 'error');
            $('zcms-preview-audit').innerHTML = `<div class="zcms-issue is-error"><strong>JSON Syntax Error:</strong> ${escapeAttr(err.message)}</div>`;
            return;
          }
        } else if (key === 'paragraphs') {
          blk.paragraphs = inp.value.split(/\n{2,}/).map((s) => s.trim()).filter(Boolean);
        } else if (key === 'headers') {
          blk.headers = inp.value.split('|').map((s) => s.trim()).filter(Boolean);
        } else if (key === 'gallery_lines') {
          block.items = inp.value.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => {
            const [src = '', alt = 'Image', caption = ''] = line.split('|').map((s) => s.trim());
            return { src, alt, caption };
          });
        } else if (key === 'width' || key === 'height' || key === 'columns' || key === 'heading_level' || key === 'max_items') {
          blk[key] = Number(inp.value) || 0;
        } else if (inp.type === 'checkbox') {
          blk[key] = Boolean(inp.checked);
        } else if (['cta_label', 'cta_href', 'image_src', 'image_alt', 'audio_url', 'action_url'].includes(key) && !inp.value.trim()) {
          blk[key] = null;
        } else if (key === 'heading' && (blk.type === 'rich_text' || blk.type === 'code_block') && !inp.value.trim()) {
          blk[key] = null;
        } else {
          blk[key] = inp.value;
        }
        setDirty(true);
        updatePreview();
      };
      inp.addEventListener(inp.tagName === 'SELECT' || inp.type === 'checkbox' ? 'change' : 'input', handler);
    });

    card.querySelectorAll('button[data-ai-act]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const act = btn.dataset.aiAct;
        if (act === 'tts') {
          const voiceSel = card.querySelector('select[data-tts-voice]');
          const speedSel = card.querySelector('select[data-tts-speed]');
          const prevTxt = btn.textContent;
          btn.disabled = true;
          btn.textContent = 'Generating...';
          try {
            const res = await apiJson('/api/v1/ai/tts', {
              method: 'POST',
              body: JSON.stringify({
                title: state.activeEntry?.seo?.title || '',
                slug: state.activeEntry?.slug || 'page',
                blocks: state.activeEntry?.blocks || [],
                voice_id: voiceSel?.value || 'orion_heart_f',
                speed: Number(speedSel?.value || 1.0)
              })
            });
            if (res.status !== 'ok' || !res.audio_url) {
              showToast(res.error || 'Could not generate audio narration.', 'error');
              return;
            }
            blk.audio_url = res.audio_url;
            blk.duration_sec = res.duration_sec || null;
            if (res.asset) state.media = [res.asset, ...state.media.filter((m) => m.id !== res.asset.id)];
            setDirty(true);
            renderMedia();
            renderBlocksEditor();
            updatePreview();
            const dur = Number(res.duration_sec || 0);
            const mins = Math.floor(dur / 60);
            const secs = String(dur % 60).padStart(2, '0');
            showToast(`Audio narration saved (${mins}:${secs})`, 'ok');
          } catch (err) {
            showToast(err.message || 'Audio narration unavailable.', 'error');
          } finally {
            btn.disabled = false;
            btn.textContent = prevTxt;
          }
          return;
        }

        const bar = btn.closest('.zcms-ai-bar');
        const field = bar?.dataset.aiField;
        const subIdx = bar?.dataset.aiSub !== undefined ? Number(bar.dataset.aiSub) : null;
        const diffSlot = subIdx === null
          ? card.querySelector(`.zcms-ai-diff-slot[data-ai-diff-for="${field}"]:not([data-ai-sub])`)
          : card.querySelector(`.zcms-ai-diff-slot[data-ai-diff-for="${field}"][data-ai-sub="${subIdx}"]`);
        const currentText = field === 'paragraphs'
          ? (blk.paragraphs || []).join('\n\n')
          : (subIdx !== null ? (blk.items?.[subIdx]?.[field] || '') : (blk[field] || ''));
        if (!String(currentText || '').trim()) {
          showToast('Add some text first before running the assistant.', 'warn');
          return;
        }
        const endpoint = act === 'grammar' ? '/api/v1/ai/grammar' : '/api/v1/ai/rewrite';
        const mode = act === 'rewrite' ? (bar.querySelector('select[data-ai-mode]')?.value || 'clear') : undefined;
        const prevTxt = btn.textContent;
        btn.disabled = true;
        btn.textContent = act === 'grammar' ? 'Checking...' : 'Rewriting...';
        try {
          const res = await apiJson(endpoint, {
            method: 'POST',
            body: JSON.stringify(act === 'grammar' ? { text: currentText } : { text: currentText, mode })
          });
          if (res.status !== 'ok') {
            showToast(res.error || 'Assistant request failed.', 'error');
            return;
          }
          if (diffSlot) {
            diffSlot.innerHTML = renderAiDiffHtml(res.word_diff, res.original, res.revised, res.changed);
            diffSlot.querySelector('button[data-diff-act="dismiss"]')?.addEventListener('click', () => {
              diffSlot.innerHTML = '';
            });
            diffSlot.querySelector('button[data-diff-act="apply"]')?.addEventListener('click', () => {
              const revised = String(res.revised || '');
              if (field === 'paragraphs') {
                blk.paragraphs = revised.split(/\n{2,}/).map((s) => s.trim()).filter(Boolean);
              } else if (subIdx !== null && blk.items?.[subIdx]) {
                blk.items[subIdx][field] = revised;
              } else {
                blk[field] = revised;
              }
              diffSlot.innerHTML = '';
              setDirty(true);
              renderBlocksEditor();
              updatePreview();
              showToast('Updated text applied.', 'ok');
            });
          }
        } catch (err) {
          showToast(err.message || 'Writing Assistant unavailable.', 'error');
        } finally {
          btn.disabled = false;
          btn.textContent = prevTxt;
        }
      });
    });
  });
}

function syncMetaFields() {
  if (!state.activeEntry) return;
  const slug = $('f-slug').value.trim() || '/';
  state.activeEntry.slug = slug.startsWith('/') ? slug : `/${slug}`;
  state.activeEntry.collection = $('f-collection').value.trim() || 'pages';
  state.activeEntry.status = $('f-status').value;
  state.activeEntry.seo.title = $('f-title').value;
  state.activeEntry.seo.description = $('f-desc').value;
  state.activeEntry.seo.canonical_path = state.activeEntry.slug;
  state.activeEntry.seo.robots = $('f-robots').value || null;
  state.activeEntry.seo.og_image = $('f-og-image').value.trim() || null;
  state.activeEntry.seo.og_image_alt = $('f-og-alt').value.trim() || null;
  if ($('f-extra-json-ld')) {
    const rawLd = $('f-extra-json-ld').value.trim();
    if (!rawLd) {
      state.activeEntry.seo.extra_json_ld = null;
    } else {
      try {
        state.activeEntry.seo.extra_json_ld = JSON.parse(rawLd);
      } catch (err) {
        setScoreBadge('Invalid JSON-LD', 'error');
        if ($('zcms-preview-audit')) {
          $('zcms-preview-audit').innerHTML = `<div class="zcms-issue is-error"><strong>Extra JSON-LD Syntax Error:</strong> ${escapeAttr(err.message)}</div>`;
        }
      }
    }
  }
  state.activeEntry.author = $('f-author').value.trim() || null;
  state.activeEntry.tags = $('f-tags').value.split(',').map((s) => s.trim()).filter(Boolean);
  state.activeEntry.excerpt = $('f-excerpt').value.trim() || null;
  state.activeEntry.locale = ($('f-locale')?.value || 'en').trim().toLowerCase() || 'en';
  state.activeEntry.translation_group = $('f-tgroup')?.value.trim() || null;
  const pubAt = $('f-publish-at')?.value.trim() || '';
  const unpubAt = $('f-unpublish-at')?.value.trim() || '';
  state.activeEntry.publish_at = pubAt ? (pubAt.length === 16 ? `${pubAt}:00Z` : pubAt) : null;
  state.activeEntry.unpublish_at = unpubAt ? (unpubAt.length === 16 ? `${unpubAt}:00Z` : unpubAt) : null;
  const tplId = $('f-template')?.value || '';
  state.activeEntry.template_id = tplId || null;
  const ovW = Number($('f-ov-width')?.value || 0);
  const ovCm = $('f-ov-color-mode')?.value || '';
  const ovTs = $('f-ov-type-scale')?.value || '';
  const ovSc = $('f-ov-schema')?.value || '';
  const ovHh = Boolean($('f-ov-hide-header')?.checked);
  const ovHf = Boolean($('f-ov-hide-footer')?.checked);
  if (ovW || ovCm || ovTs || ovSc || ovHh || ovHf) {
    state.activeEntry.layout_overrides = {
      max_width_px: ovW >= 560 && ovW <= 1440 ? ovW : null,
      color_mode: ovCm || null,
      type_scale: ovTs || null,
      hide_header: ovHh ? true : null,
      hide_footer: ovHf ? true : null,
      schema_type: ovSc || null
    };
  } else {
    state.activeEntry.layout_overrides = null;
  }
  state.activeEntry.updated_at = new Date().toISOString();
}

async function updatePreview() {
  if (!state.activeEntry) return;
  syncMetaFields();
  let result = runWasmPreview(state.activeEntry, state.theme, state.layout, state.entries);
  if (!result) {
    result = await apiJson('/api/v1/preview', {
      method: 'POST',
      body: JSON.stringify({
        entry: state.activeEntry,
        theme: state.theme,
        layout: state.layout,
        page_templates: state.pageTemplates?.custom || [],
        schemas: state.schemas || []
      })
    });
  }
  if (!result.ok) {
    setScoreBadge('Invalid', 'error');
    $('zcms-preview-audit').innerHTML = (result.validation_errors || ['Validation error'])
      .map((e) => `<div class="zcms-issue is-error">${escapeAttr(e)}</div>`).join('');
    return;
  }
  $('zcms-preview-frame').srcdoc = result.html;
  if ($('zcms-layout-preview')) $('zcms-layout-preview').srcdoc = result.html;
  if ($('zcms-theme-preview')) $('zcms-theme-preview').srcdoc = result.html;
  $('zcms-preview-md').textContent = result.markdown;
  const audit = result.audit || { score: 0, issues: [] };
  const level = audit.score < 70 ? 'error' : (audit.score < 90 ? 'warning' : 'ok');
  setScoreBadge(`SEO: ${audit.score}/100`, level);
  $('zcms-preview-audit').innerHTML = audit.issues.length
    ? audit.issues.map((iss) => `<div class="zcms-issue is-${iss.severity}"><strong>${iss.code}</strong>: ${escapeAttr(iss.message)}</div>`).join('')
    : '<div class="zcms-issue">All on-page SEO, heading, CLS, and guardrail checks passed (100/100).</div>';
}

function renderLayoutForm() {
  const l = state.layout;
  if (!l) return;
  $('l-brand').value = l.brand_name || '';
  $('l-header-style').value = l.header_style || 'split';
  $('l-logo').value = l.logo_url || '';
  $('l-favicon').value = l.favicon_url || '';
  if ($('l-logo-picker')) $('l-logo-picker').innerHTML = mediaOptionsHtml();
  if ($('l-favicon-picker')) $('l-favicon-picker').innerHTML = mediaOptionsHtml();
  $('l-verify').value = l.verification_meta || '';
  $('l-footer-text').value = l.footer_text || '';
  $('l-custom-css').value = l.custom_css || '';
  if ($('l-custom-robots')) $('l-custom-robots').value = l.custom_robots_txt || '';

  const renderLinkList = (elId, arr, keyName) => {
    $(elId).innerHTML = (arr || []).map((item, idx) => `<div class="zcms-row-between" data-lidx="${idx}">
      <input style="flex:1" data-lk="label" value="${escapeAttr(item.label)}" placeholder="Label">
      <input style="flex:1" data-lk="href" value="${escapeAttr(item.href)}" placeholder="/about">
      <button type="button" class="zcms-btn zcms-btn-danger" data-lrm="${keyName}">✕</button>
    </div>`).join('');
    $(elId).querySelectorAll('input[data-lk]').forEach((inp) => {
      inp.addEventListener('input', () => {
        const idx = Number(inp.closest('[data-lidx]').dataset.lidx);
        arr[idx][inp.dataset.lk] = inp.value;
      });
    });
    $(elId).querySelectorAll('button[data-lrm]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.closest('[data-lidx]').dataset.lidx);
        arr.splice(idx, 1);
        renderLayoutForm();
      });
    });
  };
  renderLinkList('l-nav-list', l.nav_links, 'nav');
  renderLinkList('l-footer-list', l.footer_links, 'footer');
}

function renderVibeButtons(containerId, activeName, onPick) {
  const el = $(containerId);
  if (!el) return;
  el.innerHTML = VIBE_PRESETS.map((v) => `
    <button type="button" class="zcms-vibe-btn ${activeName === v.id ? 'is-selected' : ''}" data-vibe="${v.id}">
      <span class="zcms-swatch" style="background:${v.accent}"></span>
      <span class="zcms-swatch" style="background:${v.bg_surface}"></span>
      ${v.label}
    </button>`).join('');
  el.querySelectorAll('button[data-vibe]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = VIBE_PRESETS.find((p) => p.id === btn.dataset.vibe);
      if (preset) onPick(preset);
    });
  });
}

function downloadJsonFile(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function renderTemplates() {
  renderVibeButtons('wiz-vibes', state.wizardTheme?.name, (preset) => {
    const { id, label, ...tokens } = preset;
    state.wizardTheme = { name: id, ...tokens };
    $('wiz-brand-color').value = preset.accent;
    renderTemplates();
  renderPageLayouts();
  syncTemplateDropdowns();
  });

  $('zcms-templates-grid').innerHTML = state.templates.map((t) => `<article class="zcms-card">
    <div class="zcms-row-between" style="margin-bottom:.4rem">
      <span class="zcms-badge">${escapeAttr(t.category)}</span>
      ${t.is_custom ? '<span class="zcms-badge zcms-badge-subtle">Custom</span>' : ''}
    </div>
    <h3>${escapeAttr(t.name)}</h3>
    <p class="zcms-muted">${escapeAttr(t.description)}</p>
    <div class="zcms-btn-group">
      <button type="button" class="zcms-btn zcms-btn-primary" data-tpl="${escapeAttr(t.id)}">Apply</button>
      <button type="button" class="zcms-btn" data-export-tpl="${escapeAttr(t.id)}">Export .json</button>
      ${t.is_custom ? `<button type="button" class="zcms-btn zcms-btn-danger" data-del-tpl="${escapeAttr(t.id)}">Delete</button>` : ''}
    </div>
  </article>`).join('');

  $('zcms-templates-grid').querySelectorAll('button[data-tpl]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const res = await apiJson('/api/v1/templates/apply', {
        method: 'POST',
        body: JSON.stringify({ template_id: btn.dataset.tpl, replace_home: true })
      });
      if (res.status === 'ok') {
        showToast(`Applied template: ${btn.dataset.tpl}`);
        await refreshAll(res.slug || '/');
      }
    });
  });

  $('zcms-templates-grid').querySelectorAll('button[data-export-tpl]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const found = state.templates.find((t) => t.id === btn.dataset.exportTpl);
      if (!found) return;
      const { is_custom, ...clean } = found;
      downloadJsonFile(`${clean.id}.zeeml-template.json`, clean);
      showToast(`Exported ${clean.id}.zeeml-template.json`);
    });
  });

  $('zcms-templates-grid').querySelectorAll('button[data-del-tpl]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await apiJson(`/api/v1/templates/custom?id=${encodeURIComponent(btn.dataset.delTpl)}`, { method: 'DELETE' });
      showToast(`Deleted custom template: ${btn.dataset.delTpl}`);
      await refreshAll();
    });
  });
}

function hexLuminance(hex) {
  const c = (hex || '#ffffff').replace('#', '');
  if (c.length !== 6) return 1;
  const rgb = [0, 2, 4].map((i) => {
    const v = parseInt(c.slice(i, i + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}

function updateContrastBadge(fgHex, bgHex) {
  const badge = $('t-contrast-badge');
  if (!badge) return;
  const l1 = hexLuminance(fgHex);
  const l2 = hexLuminance(bgHex);
  const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  const rounded = ratio.toFixed(1);
  if (ratio >= 4.5) {
    badge.textContent = `Contrast ${rounded}:1 (WCAG AA ✓)`;
    badge.className = 'zcms-badge zcms-badge-ok';
  } else {
    badge.textContent = `Low Contrast ${rounded}:1 (< 4.5:1)`;
    badge.className = 'zcms-badge zcms-badge-warn';
  }
}

function renderThemeForm() {
  const t = state.theme;
  if (!t) return;
  renderVibeButtons('theme-vibes', t.name, (preset) => {
    const { id, label, ...tokens } = preset;
    state.theme = { ...state.theme, name: id, ...tokens };
    renderThemeForm();
    updatePreview();
    showToast(`Previewing ${label} — click Save Style to persist`);
  });
  $('t-harmony-color').value = t.accent || '#1e3a8a';
  $('t-name').value = t.name;
  $('t-bg').value = t.bg_surface;
  $('t-card').value = t.bg_card;
  $('t-text').value = t.text_primary;
  $('t-muted').value = t.text_muted;
  $('t-accent').value = t.accent;
  if ($('t-accent2')) $('t-accent2').value = t.accent_secondary || '#4f46e5';
  $('t-border').value = t.border;
  $('t-radius').value = t.radius_px;
  $('t-maxw').value = t.max_width_px;
  $('t-font-sans').value = t.font_sans;
  $('t-font-heading').value = t.font_heading;
  if ($('t-font-pairing')) $('t-font-pairing').value = t.font_pairing || 'system-clean';
  if ($('t-color-mode')) $('t-color-mode').value = t.color_mode || 'light';
  if ($('t-type-scale')) $('t-type-scale').value = t.type_scale || 'balanced';
  if ($('t-btn-style')) $('t-btn-style').value = t.button_style || 'solid';
  if ($('t-card-style')) $('t-card-style').value = t.card_style || 'bordered';
  if ($('t-sec-spacing')) $('t-sec-spacing').value = t.section_spacing || 'balanced';
  if ($('t-h-weight')) $('t-h-weight').value = String(t.heading_weight || 700);
  if ($('t-hero-grad')) $('t-hero-grad').checked = Boolean(t.hero_gradient);
  updateContrastBadge(t.color_mode === 'dark' ? '#f8fafc' : t.text_primary, t.color_mode === 'dark' ? '#0b1120' : t.bg_surface);

  const sh = state.themeShell || {};
  if ($('sh-enabled')) $('sh-enabled').checked = Boolean(sh.enabled);
  if ($('sh-header')) $('sh-header').value = sh.custom_header_html || '';
  if ($('sh-footer')) $('sh-footer').value = sh.custom_footer_html || '';
  if ($('sh-css')) $('sh-css').value = sh.custom_css || '';
}

function renderMedia() {
  const folders = Array.from(new Set(['/', ...state.media.map((m) => m.folder || '/')])).sort();
  const folderSel = $('m-folder-filter');
  if (folderSel) {
    const prev = folderSel.value || 'all';
    folderSel.innerHTML = '<option value="all">All Folders</option>' + folders.map((f) => `<option value="${escapeAttr(f)}" ${prev === f ? 'selected' : ''}>${escapeAttr(f)}</option>`).join('');
  }
  const q = ($('m-search')?.value || '').trim().toLowerCase();
  const kindF = $('m-kind-filter')?.value || 'all';
  const fld = folderSel?.value || 'all';
  const sortBy = $('m-sort')?.value || 'newest';
  let items = state.media.filter((m) => {
    const k = m.media_kind || 'image';
    if (kindF !== 'all' && k !== kindF) return false;
    if (fld !== 'all' && (m.folder || '/') !== fld) return false;
    if (q && !(m.filename || '').toLowerCase().includes(q) && !(m.alt || '').toLowerCase().includes(q) && !(m.caption || '').toLowerCase().includes(q)) return false;
    return true;
  });
  if (sortBy === 'name') items.sort((a, b) => a.filename.localeCompare(b.filename));
  else if (sortBy === 'size') items.sort((a, b) => (b.bytes_len || 0) - (a.bytes_len || 0));

  const isTable = state.mediaView === 'table';
  $('zcms-media-grid')?.classList.toggle('is-hidden', isTable);
  $('zcms-media-table-wrap')?.classList.toggle('is-hidden', !isTable);

  $('zcms-media-grid').innerHTML = items.map((m) => {
    const kind = m.media_kind || 'image';
    let thumbHtml = `<img class="zcms-media-thumb" src="${escapeAttr(m.url)}?v=${m.bytes_len}" alt="${escapeAttr(m.alt)}" width="${m.width || 320}" height="${m.height || 180}">`;
    if (kind === 'video') {
      thumbHtml = `<video class="zcms-media-thumb" controls preload="metadata" src="${escapeAttr(m.url)}"></video>`;
    } else if (kind === 'audio') {
      thumbHtml = `<div class="zcms-media-thumb" style="display:flex;align-items:center;justify-content:center;background:#f8fafc;padding:.5rem"><audio controls preload="metadata" src="${escapeAttr(m.url)}" style="width:100%"></audio></div>`;
    } else if (kind === 'document') {
      thumbHtml = `<div class="zcms-media-thumb" style="display:flex;align-items:center;justify-content:center;background:#eff6ff;color:var(--accent);font-weight:700;font-size:18px">PDF Document</div>`;
    }
    const dims = kind === 'image' ? `${m.width}×${m.height} · ` : `${kind.toUpperCase()} · `;
    return `<article class="zcms-card">
    ${thumbHtml}
    <strong>${escapeAttr(m.filename)}</strong>
    <div class="zcms-muted" style="font-size:12px"><code>${escapeAttr(m.folder || '/')}</code> · ${dims}${Math.max(1, Math.round((m.bytes_len || 0) / 1024))} KB</div>
    ${m.caption ? `<div class="zcms-muted" style="font-size:12px">${escapeAttr(m.caption)}</div>` : ''}
    <div class="zcms-btn-group" style="margin-top:.5rem">
      <button type="button" class="zcms-btn" data-edit-media="${escapeAttr(m.id)}">Edit</button>
      <button type="button" class="zcms-btn" data-copy="${escapeAttr(m.url)}">Copy Link</button>
      <button type="button" class="zcms-btn zcms-btn-danger" data-del-media="${escapeAttr(m.id)}">Delete</button>
    </div>
  </article>`;
  }).join('') || '<p class="zcms-muted">No matching media files.</p>';

  if ($('zcms-media-table-body')) {
    $('zcms-media-table-body').innerHTML = items.map((m) => `<tr>
      <td><img src="${escapeAttr(m.url)}?v=${m.bytes_len}" alt="${escapeAttr(m.alt)}" style="width:48px;height:34px;object-fit:cover;border-radius:4px"></td>
      <td><strong>${escapeAttr(m.filename)}</strong></td>
      <td><code>${escapeAttr(m.folder || '/')}</code></td>
      <td>${m.width}×${m.height}</td>
      <td>${escapeAttr(m.alt)}</td>
      <td><div class="zcms-btn-group">
        <button type="button" class="zcms-btn" data-edit-media="${escapeAttr(m.id)}">Edit / Replace</button>
        <button type="button" class="zcms-btn zcms-btn-danger" data-del-media="${escapeAttr(m.id)}">Delete</button>
      </div></td>
    </tr>`).join('') || '<tr><td colspan="6" class="zcms-muted">No matching media assets.</td></tr>';
  }

  document.querySelectorAll('button[data-copy]').forEach((b) => {
    b.addEventListener('click', () => {
      navigator.clipboard?.writeText(b.dataset.copy);
      showToast(`Copied ${b.dataset.copy}`);
    });
  });
  document.querySelectorAll('button[data-edit-media]').forEach((b) => {
    b.addEventListener('click', () => {
      const m = state.media.find((x) => x.id === b.dataset.editMedia);
      if (!m) return;
      state.editingMediaId = m.id;
      $('mm-filename').value = m.filename || '';
      $('mm-folder').value = m.folder || '/';
      $('mm-alt').value = m.alt || '';
      $('mm-caption').value = m.caption || '';
      $('mm-url-preview').textContent = m.url;
      $('mm-replace-file').value = '';
      renderCropPreview(`${m.url}?v=${m.bytes_len}`);
      $('zcms-media-modal')?.showModal();
    });
  });
  document.querySelectorAll('button[data-del-media]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiJson(`/api/v1/media?id=${encodeURIComponent(b.dataset.delMedia)}`, { method: 'DELETE' });
      showToast('Deleted media asset');
      await refreshAll();
    });
  });
}

function renderRedirects() {
  $('zcms-redirect-list').innerHTML = state.redirects.map((r) => `<li class="zcms-row-between" style="cursor:default">
    <span><strong>${r.status_code}</strong> ${escapeAttr(r.from_path)} → ${escapeAttr(r.to_path || '(Gone)')}</span>
    <button type="button" class="zcms-btn zcms-btn-danger" data-del-red="${escapeAttr(r.from_path)}">Delete</button>
  </li>`).join('') || '<li class="zcms-muted">No redirect rules configured.</li>';

  $('zcms-redirect-list').querySelectorAll('button[data-del-red]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiJson(`/api/v1/redirects?from=${encodeURIComponent(b.dataset.delRed)}`, { method: 'DELETE' });
      showToast('Redirect removed');
      await refreshAll();
    });
  });
}

function renderIntegrations() {
  const i = state.integrations || {};
  $('i-ga4').value = i.ga4_id || '';
  $('i-gtm').value = i.gtm_id || '';
  $('i-clarity').value = i.clarity_id || '';
  $('i-plausible-dom').value = i.plausible_domain || '';
  $('i-plausible-url').value = i.plausible_script_url || '';
  $('i-cf-token').value = i.cloudflare_beacon_token || '';
  $('i-umami-id').value = i.umami_website_id || '';
  $('i-umami-url').value = i.umami_script_url || '';
  $('i-bing').value = i.bing_verification || '';
  $('i-indexnow').value = i.indexnow_key || '';
  const idxLink = $('i-indexnow-verify');
  if (idxLink) {
    if (i.indexnow_key) {
      idxLink.href = `/${encodeURIComponent(i.indexnow_key)}.txt`;
      idxLink.classList.remove('is-hidden');
    } else {
      idxLink.classList.add('is-hidden');
    }
  }
  $('i-form-url').value = i.form_webhook_url || '';
  $('i-dnt').checked = Boolean(i.respect_dnt);

  const origin = window.location.origin;
  if ($('zcms-form-snippet')) {
    $('zcms-form-snippet').textContent = `fetch('${origin}/api/v1/forms/submit', {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/json' },\n  body: JSON.stringify({\n    form_name: 'contact',\n    name: 'Jane Doe',\n    email: 'jane@example.com',\n    message: 'Hello!',\n    source_slug: window.location.pathname,\n    _hp: '' // leave empty (spam honeypot)\n  })\n});`;
  }
  if ($('zcms-log-snippet')) {
    $('zcms-log-snippet').textContent = `# Stream last 200 Nginx access log lines via cron:\ntail -n 200 /var/log/nginx/access.log | jq -Rs '{raw_logs: .}' | \\\n  curl -s -X POST ${origin}/api/v1/seo/logs/ingest \\\n    -H "Content-Type: application/json" \\\n    -H "Authorization: Bearer $ZEEML_CMS_API_TOKEN" \\\n    --data-binary @-`;
  }

  $('zcms-webhook-list').innerHTML = (state.webhooks || []).map((w) => {
    const hdrCount = (w.headers || []).length;
    const label = w.name ? `${w.name} — ${w.url}` : w.url;
    return `<li class="zcms-row-between" style="cursor:default">
      <div>
        <strong>${escapeAttr(label)}</strong>
        <div class="zcms-muted" style="font-size:12px">${escapeAttr((w.events || []).join(', '))}${w.secret ? ' · HMAC signed' : ''}${hdrCount ? ` · ${hdrCount} custom header${hdrCount === 1 ? '' : 's'}` : ''}</div>
      </div>
      <div class="zcms-btn-group">
        <button type="button" class="zcms-btn" data-trigger-wh="${escapeAttr(w.id)}">Trigger Test</button>
        <button type="button" class="zcms-btn zcms-btn-danger" data-del-wh="${escapeAttr(w.id)}">Delete</button>
      </div>
    </li>`;
  }).join('') || '<li class="zcms-muted">No outbound webhooks registered.</li>';

  $('zcms-webhook-list').querySelectorAll('button[data-trigger-wh]').forEach((b) => {
    b.addEventListener('click', async () => {
      b.disabled = true;
      b.textContent = 'Sending...';
      const res = await apiJson('/api/v1/webhooks/trigger', {
        method: 'POST',
        body: JSON.stringify({ id: b.dataset.triggerWh })
      });
      b.disabled = false;
      b.textContent = 'Trigger Test';
      if (res.status === 'ok' && res.delivery) {
        const d = res.delivery;
        showToast(d.ok ? `Webhook OK: HTTP ${d.status_code} (${d.latency_ms}ms)` : `Webhook failed: ${d.error || `HTTP ${d.status_code}`} (${d.latency_ms}ms)`);
        await refreshAll();
      } else {
        showToast(res.error || 'Webhook trigger failed');
      }
    });
  });

  $('zcms-webhook-list').querySelectorAll('button[data-del-wh]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiJson(`/api/v1/webhooks?id=${encodeURIComponent(b.dataset.delWh)}`, { method: 'DELETE' });
      showToast('Webhook deleted');
      await refreshAll();
    });
  });

  if ($('zcms-webhook-deliveries')) {
    $('zcms-webhook-deliveries').innerHTML = (state.webhookDeliveries || []).slice(0, 15).map((d) => `
      <li class="zcms-row-between" style="cursor:default">
        <div>
          <span class="zcms-badge ${d.ok ? 'zcms-badge-ok' : 'zcms-badge-warn'}">${d.ok ? `HTTP ${d.status_code}` : (d.status_code ? `HTTP ${d.status_code}` : 'ERR')}</span>
          <strong>${escapeAttr(d.event)}</strong> → <span class="zcms-muted">${escapeAttr(d.url)}</span>
          <div class="zcms-muted" style="font-size:12px">${d.latency_ms}ms · ${escapeAttr(formatEpoch(d.created_at_epoch_sec))}${d.error ? ` · ${escapeAttr(d.error)}` : (d.response_snippet ? ` · ${escapeAttr(d.response_snippet)}` : '')}</div>
        </div>
      </li>
    `).join('') || '<li class="zcms-muted">No webhook deliveries yet. Click "Trigger Test" or save an entry to test.</li>';
  }

  $('zcms-forms-list').innerHTML = (state.submissions || []).map((s) => `<li class="zcms-row-between" style="cursor:default">
    <span><strong>${escapeAttr(s.name)} (${escapeAttr(s.email)})</strong><div class="zcms-muted">${escapeAttr(s.message)}</div></span>
    <button type="button" class="zcms-btn zcms-btn-danger" data-del-form="${escapeAttr(String(s.id))}">Delete</button>
  </li>`).join('') || '<li class="zcms-muted">No form submissions yet.</li>';

  $('zcms-forms-list').querySelectorAll('button[data-del-form]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiJson(`/api/v1/forms/submissions?id=${encodeURIComponent(b.dataset.delForm)}`, { method: 'DELETE' });
      showToast('Submission removed');
      await refreshAll();
    });
  });
}

function renderHeadlessCards() {
  const origin = window.location.origin;
  const items = [
    ['Headless Entries JSON', `${origin}/api/v1/entries`],
    ['Site Layout & Nav JSON', `${origin}/api/v1/layout`],
    ['Integrations Config JSON', `${origin}/api/v1/integrations`],
    ['Webhooks REST API', `${origin}/api/v1/webhooks`],
    ['Site Health Report', `${origin}/api/v1/seo/site-health`],
    ['Crawler Pulse Summary', `${origin}/api/v1/seo/crawler-pulse`],
    ['Markdown Twin (.md)', `${origin}/index.md`],
    ['XML Sitemap / RSS / llms.txt', `${origin}/sitemap.xml`]
  ];
  $('zcms-headless-cards').innerHTML = items.map(([name, url]) => `<article class="zcms-card">
    <h3>${escapeAttr(name)}</h3>
    <code style="word-break:break-all;font-size:12px">${escapeAttr(url)}</code>
    <div style="margin-top:.65rem"><a class="zcms-btn" href="${escapeAttr(url)}" target="_blank" rel="noopener">Open Endpoint ↗</a></div>
  </article>`).join('');

  if ($('zcms-headless-snippets')) {
    $('zcms-headless-snippets').textContent = `# 1. Fetch all entries (curl)\ncurl -s ${origin}/api/v1/entries\n\n# 2. Fetch rendered HTML + Markdown + SEO Audit (JavaScript)\nconst { entry, html, markdown, audit } = await fetch('${origin}/api/v1/entries?slug=/').then(r => r.json());\n\n# 3. Publish / Update entry with Bearer token (Python)\nimport requests\nrequests.post('${origin}/api/v1/entries',\n  headers={'Authorization': 'Bearer YOUR_TOKEN'},\n  json=entry_payload)\n\n# 4. Full Site JSON Backup\ncurl -s ${origin}/api/v1/system/backup -o zeeml-backup.json`;
  }
  if ($('zcms-mcp-snippets')) {
    $('zcms-mcp-snippets').textContent = `// Option 1: Streamable HTTP (Claude Code / Cursor / Antigravity / Codex)\n{\n  "mcpServers": {\n    "zeeml-cms": {\n      "url": "${origin}/mcp",\n      "headers": {\n        "Authorization": "Bearer YOUR_API_KEY"\n      }\n    }\n  }\n}\n\n// Option 2: Local Stdio Bridge (single binary)\n{\n  "mcpServers": {\n    "zeeml-cms": {\n      "command": "zeeml-cms",\n      "args": ["mcp", "--url", "${origin}"],\n      "env": {\n        "ZEEML_CMS_TOKEN": "YOUR_API_KEY"\n      }\n    }\n  }\n}`;
  }
}

function renderSiteHealth() {
  const h = state.siteHealth;
  if (!h) return;
  $('zcms-health-kpis').innerHTML = [
    ['Site Health Score', `${h.overall_score}/100`],
    ['Published Pages', String(h.total_published)],
    ['Orphan Pages', String(h.orphan_pages.length)],
    ['Broken Internal Links', String(h.broken_internal_links.length)],
    ['Redirect Chains', String(h.redirect_chains.length)],
    ['Duplicate Titles', String(h.duplicate_titles.length)]
  ].map(([k, v]) => `<div class="zcms-kpi"><span>${k}</span><strong>${v}</strong></div>`).join('');

  const alerts = [];
  for (const o of h.orphan_pages) alerts.push(`<div class="zcms-issue is-warning"><strong>Orphan Page:</strong> ${escapeAttr(o)} has 0 internal inbound links.</div>`);
  for (const b of h.broken_internal_links) alerts.push(`<div class="zcms-issue is-error"><strong>Broken Link:</strong> ${escapeAttr(b.from_slug)} → ${escapeAttr(b.target_path)} (${escapeAttr(b.reason)})</div>`);
  for (const c of h.redirect_chains) alerts.push(`<div class="zcms-issue is-warning"><strong>Redirect Chain:</strong> ${escapeAttr(c.hops.join(' → '))}</div>`);
  $('zcms-health-alerts').innerHTML = alerts.length ? alerts.join('') : '<div class="zcms-issue">Zero orphan pages, broken internal links, or redirect chains detected.</div>';

  const monoCard = $('zcms-sh-monotony-card');
  const monoList = $('zcms-sh-monotony-list');
  const warnings = h.monotony_warnings || [];
  if (monoCard && monoList) {
    monoCard.classList.toggle('is-hidden', warnings.length === 0);
    monoList.innerHTML = warnings.map((w) => `<div class="zcms-issue is-warning"><strong>${escapeAttr(w.collection)}:</strong> ${escapeAttr(w.message)}</div>`).join('');
  }

  $('zcms-health-pages').innerHTML = (h.pages || []).map((p) => `<tr>
    <td><strong>${escapeAttr(p.slug)}</strong></td>
    <td>${Number(p.score) || 0}/100</td>
    <td>${Number(p.inbound_links) || 0} / ${Number(p.outbound_links) || 0}</td>
    <td>${Number(p.issues_count) || 0}</td>
    <td><button type="button" class="zcms-btn" data-jump="${escapeAttr(p.slug)}">Edit</button></td>
  </tr>`).join('');

  $('zcms-health-pages').querySelectorAll('button[data-jump]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetSlug = btn.getAttribute('data-jump');
      document.querySelector('.zcms-tab[data-tab="editor"]')?.click();
      if (!state.entries.some((e) => e.slug === targetSlug)) {
        const res = await apiJson('/api/v1/entries');
        state.entries = res.entries || [];
      }
      selectEntry(targetSlug);
    });
  });
}

function formatBytesShort(bytes) {
  const b = Number(bytes || 0);
  if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

function renderSeoWizardSnippet() {
  const out = $('zcms-seo-snippet-out');
  if (!out) return;
  const snippets = state.seoSnippets || {};
  let raw = snippets[state.seoWizardTab] || 'Loading setup snippet...';
  if (state.seoIngestToken) {
    raw = raw.replaceAll('<seo:ingest token>', state.seoIngestToken);
  }
  out.textContent = raw;
}

function fmtHits(n) {
  const num = Number(n || 0);
  return `${num} ${num === 1 ? 'hit' : 'hits'}`;
}

function renderPulseTrendSvg(series) {
  if (!Array.isArray(series) || series.length === 0) {
    return '<div class="zcms-muted">No daily crawl history recorded yet. Connect your VPS log tailer or Cloudflare Worker to populate 30-day trends.</div>';
  }
  const w = 720;
  const h = 148;
  const pad = 22;
  const innerW = w - pad * 2;
  const innerH = h - 34;
  const multiYear = new Set(series.map((d) => String(d.date).slice(0, 4))).size > 1;
  const maxVal = Math.max(1, ...series.map((d) => (d.search_verified || 0) + (d.ai_verified || 0) + (d.spoofed || 0) + (d.waste_hits || 0)));
  const barW = Math.max(6, Math.min(26, Math.floor(innerW / series.length) - 4));
  const step = innerW / series.length;
  const bars = series.map((d, i) => {
    const x = Math.round(pad + i * step + (step - barW) / 2);
    let y = 12 + innerH;
    const segs = [
      [d.search_verified || 0, '#1B2F7A'],
      [d.ai_verified || 0, '#0E7490'],
      [d.spoofed || 0, '#D97706'],
      [d.waste_hits || 0, '#DC2626']
    ];
    const rects = segs.map(([val, color]) => {
      if (!val) return '';
      const bh = Math.max(2, Math.round((val / maxVal) * innerH));
      y -= bh;
      return `<rect x="${x}" y="${y}" width="${barW}" height="${bh}" rx="2" fill="${color}"><title>${escapeAttr(d.date)}: ${val}</title></rect>`;
    }).join('');
    const showLbl = series.length <= 10 || i === 0 || i === series.length - 1 || i % Math.ceil(series.length / 6) === 0;
    const labelText = multiYear ? String(d.date).slice(2) : String(d.date).slice(5);
    const lbl = showLbl ? `<text x="${x + barW / 2}" y="${h - 4}" text-anchor="middle" font-size="9" fill="#64748B">${escapeAttr(labelText)}</text>` : '';
    return rects + lbl;
  }).join('');
  return `<svg viewBox="0 0 ${w} ${h}" class="zcms-trend-svg" role="img" aria-label="Daily crawler traffic trend">${bars}</svg>`;
}

function renderCrawlerPulse() {
  const p = state.crawlerPulse;
  if (!p) return;
  const d = p.diagnostics || {};
  const srcs = p.sources || {};

  const warnEl = $('zcms-pulse-proxy-warn');
  if (warnEl) {
    if (d.proxy_trust_warning) {
      warnEl.style.display = 'block';
      warnEl.textContent = 'Proxy headers detected while ZEEML_CMS_TRUSTED_PROXIES is empty. Real Googlebot/Bingbot IPs may appear spoofed until you set ZEEML_CMS_TRUSTED_PROXIES=127.0.0.1,::1.';
    } else {
      warnEl.style.display = 'none';
    }
  }

  const srcEl = $('zcms-pulse-sources');
  if (srcEl) {
    const syncText = d.bot_ranges_last_synced_epoch
      ? `Synced (${d.bot_ranges_cidr_count || 0} CIDRs)`
      : `Built-in (${d.bot_ranges_cidr_count || 0} CIDRs)`;
    const tailerPill = d.tailer_enabled
      ? (d.tailer_last_error ? `is-warn` : `is-ok`)
      : '';
    const cfHits = srcs.cloudflare_worker || 0;
    const sdkHits = srcs.sdk_middleware || 0;
    const originHits = srcs.live_middleware || 0;
    const tailHits = srcs.log_tailer || 0;
    srcEl.innerHTML = [
      `<span class="zcms-source-pill is-ok">Origin Live: ${originHits}</span>`,
      `<span class="zcms-source-pill ${tailerPill}">VPS Log Tailer: ${d.tailer_enabled ? fmtHits(tailHits) : 'Off'}</span>`,
      `<span class="zcms-source-pill ${cfHits > 0 ? 'is-ok' : ''}">Cloudflare Edge: ${cfHits > 0 ? fmtHits(cfHits) : 'Not Connected'}</span>`,
      `<span class="zcms-source-pill ${sdkHits > 0 ? 'is-ok' : ''}">Headless SDK: ${sdkHits > 0 ? fmtHits(sdkHits) : 'Not Connected'}</span>`,
      `<span class="zcms-source-pill ${d.bot_ranges_last_synced_epoch ? 'is-ok' : ''}">Bot IP DB: ${escapeAttr(syncText)}</span>`
    ].join('');
  }

  const verPct = p.total_crawler_hits > 0 ? `${Math.round((p.verified_hits / p.total_crawler_hits) * 100)}%` : '0%';
  const edgePct = p.edge_cache_total > 0 ? `${Math.round((p.edge_cache_hits / p.edge_cache_total) * 100)}%` : '—';
  $('zcms-pulse-kpis').innerHTML = [
    ['Total Hits', String(p.total_crawler_hits)],
    ['Verified', `${p.verified_hits} (${verPct})`],
    ['Search / AI', `${p.search_bot_hits || 0} / ${p.ai_bot_hits || 0}`],
    ['Bandwidth', formatBytesShort(p.total_bytes_sent || 0)],
    ['Avg / p95 TTFB', `${p.avg_ttfb_ms || 0} / ${p.p95_ttfb_ms || 0} ms`],
    ['Edge Cache Hit', edgePct],
    ['Spoofed Alerts', String(p.spoof_suspected_hits)],
    ['Budget Waste', String(p.crawl_budget_waste_hits)]
  ].map(([k, v]) => `<div class="zcms-kpi"><span>${k}</span><strong>${v}</strong></div>`).join('');

  if ($('zcms-pulse-trend')) {
    $('zcms-pulse-trend').innerHTML = renderPulseTrendSvg(p.daily_series || []);
  }

  $('zcms-pulse-families').innerHTML = (p.by_family || []).map((f) => `<tr>
    <td><strong>${escapeAttr(f.family)}</strong></td>
    <td><span class="zcms-tag">${escapeAttr(f.category || 'search')}</span></td>
    <td>${Number(f.total) || 0}</td>
    <td>${Number(f.verified) || 0}</td>
    <td>${Number(f.spoofed) || 0}</td>
    <td>${Number(f.waste_hits) || 0}</td>
  </tr>`).join('') || '<tr><td colspan="6" class="zcms-muted">No crawler visits recorded yet.</td></tr>';

  const wb = p.waste_breakdown || {};
  if ($('zcms-pulse-waste-breakdown')) {
    $('zcms-pulse-waste-breakdown').innerHTML = [
      ['404 Not Found', wb.status_404 || 0],
      ['301/302 Redirects', wb.status_3xx || 0],
      ['5xx Errors', wb.status_5xx || 0],
      ['Other 4xx', wb.other_4xx || 0],
      ['Spoofed Bots', wb.spoofed_hits || 0]
    ].map(([k, v]) => `<div class="zcms-waste-pill"><span>${k}</span><strong>${v}</strong></div>`).join('');
  }

  const unvis = [];
  for (const s of (p.never_visited_published || [])) {
    unvis.push(`<div class="zcms-issue is-warning"><strong>Never visited:</strong> ${escapeAttr(s)}</div>`);
  }
  for (const st of (p.stale_published || []).slice(0, 8)) {
    const cls = st.days_since_visit >= 14 ? 'is-warning' : '';
    unvis.push(`<div class="zcms-issue ${cls}"><strong>${escapeAttr(st.path)}:</strong> last Googlebot ${Number(st.days_since_visit) || 0}d ago (${fmtHits(st.total_hits)})</div>`);
  }
  $('zcms-pulse-unvisited').innerHTML = unvis.join('') || '<div class="zcms-issue">All published pages have fresh crawler visits.</div>';

  const pathHtml = [];
  for (const sp of (p.slow_paths || []).slice(0, 5)) {
    const isSlow = Number(sp.avg_ttfb_ms || 0) >= 300;
    const cls = isSlow ? 'is-warning' : '';
    const lbl = isSlow ? 'Slow' : 'Latency';
    pathHtml.push(`<div class="zcms-issue ${cls}"><strong>${lbl} ${Number(sp.avg_ttfb_ms) || 0} ms avg (max ${Number(sp.max_ttfb_ms) || 0}):</strong> ${escapeAttr(sp.path)} (${fmtHits(sp.hits)})</div>`);
  }
  for (const w of (p.waste_paths || []).slice(0, 5)) {
    pathHtml.push(`<div class="zcms-issue is-error"><strong>Waste HTTP ${Number(w.last_status) || 0}:</strong> ${escapeAttr(w.path)} (${fmtHits(w.hits)})</div>`);
  }
  for (const t of (p.top_crawled_paths || []).slice(0, 5)) {
    const ms = t.avg_ttfb_ms ? ` · ${Number(t.avg_ttfb_ms) || 0} ms` : '';
    pathHtml.push(`<div class="zcms-issue"><strong>HTTP ${Number(t.last_status) || 0}:</strong> ${escapeAttr(t.path)} (${fmtHits(t.hits)}${ms})</div>`);
  }
  $('zcms-pulse-paths').innerHTML = pathHtml.join('') || '<div class="zcms-muted">Connect a live log source or receive crawler traffic to populate route pulse.</div>';
}

async function refreshAll(selectSlug = null) {
  const [authRes, brandRes] = await Promise.all([
    apiJson('/api/v1/auth/status'),
    apiJson('/api/v1/settings/branding')
  ]);
  if (brandRes.branding) {
    state.branding = brandRes.branding;
    applyBranding();
  }
  state.authStatus = authRes.status === 'ok' ? authRes : state.authStatus;
  if (!state.authStatus.has_admin && state.authStatus.env_mode === 'production') {
    renderSecurity();
    showAuthOverlay('setup');
    return;
  }
  if (state.authStatus.has_admin && !state.authStatus.authenticated) {
    renderSecurity();
    showAuthOverlay('login');
    return;
  }
  hideAuthOverlay();

  const [health, entriesRes, themeRes, shellRes, layoutRes, tplRes, pageTplRes, mediaRes, redRes, intRes, whRes, dlvRes, tokRes, trTokRes, auditRes, usersRes, schemasRes, compsRes, pubPolRes, smtpRes, formRes, siteHealthRes, pulseRes] = await Promise.all([
    apiJson('/api/v1/health'),
    apiJson('/api/v1/entries'),
    apiJson('/api/v1/theme'),
    apiJson('/api/v1/theme/shell'),
    apiJson('/api/v1/layout'),
    apiJson('/api/v1/templates'),
    apiJson('/api/v1/page-templates'),
    apiJson('/api/v1/media'),
    apiJson('/api/v1/redirects'),
    apiJson('/api/v1/integrations'),
    apiJson('/api/v1/webhooks'),
    apiJson('/api/v1/webhooks/deliveries'),
    apiJson('/api/v1/tokens'),
    apiJson('/api/v1/transfer-tokens'),
    apiJson('/api/v1/audit-logs?limit=100'),
    apiJson('/api/v1/users'),
    apiJson('/api/v1/schemas'),
    apiJson('/api/v1/components'),
    apiJson('/api/v1/settings/public-permissions'),
    apiJson('/api/v1/settings/smtp'),
    apiJson('/api/v1/forms/submissions'),
    apiJson('/api/v1/seo/site-health'),
    apiJson('/api/v1/seo/crawler-pulse')
  ]);
  $('zcms-engine-badge').textContent = `${health.entries} page${health.entries === 1 ? '' : 's'}`;
  const authBadge = $('zcms-auth-badge');
  if (authBadge) {
    if (state.authStatus.authenticated && state.authStatus.user) {
      authBadge.textContent = `${state.authStatus.user.name || state.authStatus.user.email}`;
      authBadge.classList.remove('zcms-badge-warn');
      authBadge.classList.add('zcms-badge-ok');
    } else if (health.auth_protected) {
      authBadge.textContent = 'Protected';
      authBadge.classList.remove('zcms-badge-warn');
      authBadge.classList.add('zcms-badge-ok');
    } else {
      authBadge.textContent = 'Setup Admin';
      authBadge.classList.remove('zcms-badge-ok');
      authBadge.classList.add('zcms-badge-warn');
    }
  }
  state.entries = entriesRes.entries || [];
  state.theme = themeRes.theme;
  if (shellRes.shell) state.themeShell = shellRes.shell;
  state.layout = layoutRes.layout;
  state.templates = tplRes.templates || [];
  if (pageTplRes && pageTplRes.status === 'ok') {
    state.pageTemplates = {
      built_in: pageTplRes.built_in || [],
      custom: pageTplRes.custom || [],
      all: pageTplRes.all || []
    };
  }
  state.media = mediaRes.media || [];
  state.redirects = redRes.redirects || [];
  state.integrations = intRes.integrations || {};
  state.webhooks = whRes.webhooks || [];
  state.webhookDeliveries = dlvRes.deliveries || [];
  state.tokens = tokRes.tokens || [];
  state.transferTokens = trTokRes.tokens || [];
  state.auditLogs = auditRes.logs || [];
  state.users = usersRes.users || [];
  state.schemas = schemasRes.schemas || [];
  state.components = compsRes.components || [];
  if (pubPolRes.policy) state.publicPolicy = pubPolRes.policy;
  if (smtpRes.smtp) state.smtpConfig = smtpRes.smtp;
  state.submissions = formRes.submissions || [];
  state.siteHealth = siteHealthRes.site_health;
  state.crawlerPulse = pulseRes.crawler_pulse;
  renderHome();
  renderContentTable();
  renderSecurity();
  renderP3Settings();
  renderGovernance();
  renderSchemas();
  renderLayoutForm();
  renderTemplates();
  renderPageLayouts();
  syncTemplateDropdowns();
  renderThemeForm();
  renderMedia();
  renderRedirects();
  renderIntegrations();
  renderHeadlessCards();
  renderSiteHealth();
  renderCrawlerPulse();
  await loadAiStatus(false);
  const target = selectSlug || state.activeEntry?.slug || state.entries[0]?.slug;
  if (target) selectEntry(target);
}

const TAB_TO_SECTION = {
  home: { section: 'home', title: 'Home' },
  content: { section: 'pages', title: 'Pages & Content' },
  editor: { section: 'pages', title: 'Page Editor' },
  schemas: { section: 'pages', title: 'Custom Data Types' },
  migrate: { section: 'pages', title: 'Pages & Content · Migrate Site' },
  media: { section: 'media', title: 'Media Library' },
  templates: { section: 'design', title: 'Design · Templates' },
  theme: { section: 'design', title: 'Design · Colors & Fonts' },
  layout: { section: 'design', title: 'Design · Header & Footer' },
  'site-health': { section: 'seo', title: 'SEO · Site Health' },
  'crawler-pulse': { section: 'seo', title: 'SEO · Search & AI Visitors' },
  redirects: { section: 'seo', title: 'SEO · URL Redirects' },
  security: { section: 'settings', title: 'Settings · Team, Access & Email' },
  integrations: { section: 'settings', title: 'Settings · Analytics & Webhooks' },
  governance: { section: 'settings', title: 'Settings · Branding & Activity' },
  upgrades: { section: 'settings', title: 'Settings · Upgrades & Versions' },
  headless: { section: 'settings', title: 'Settings · Developer API' }
};

function navigateTo(tabId) {
  const meta = TAB_TO_SECTION[tabId] || TAB_TO_SECTION.home;
  document.querySelectorAll('.zcms-nav-item').forEach((n) => {
    const isMatch = n.dataset.section === meta.section;
    n.classList.toggle('is-active', isMatch && !n.closest('.zcms-nav-group'));
  });
  document.querySelectorAll('.zcms-nav-group').forEach((grp) => {
    const isMatch = grp.dataset.group === meta.section;
    if (isMatch) {
      grp.classList.add('is-open');
      grp.querySelector('.zcms-nav-item')?.setAttribute('aria-expanded', 'true');
    }
  });
  document.querySelectorAll('.zcms-tab').forEach((t) => {
    t.classList.toggle('is-active', t.dataset.tab === tabId);
  });
  document.querySelectorAll('.zcms-view').forEach((v) => {
    v.classList.toggle('is-active', v.id === `tab-${tabId}`);
  });
  if ($('zcms-page-title')) $('zcms-page-title').textContent = meta.title;
  document.body.classList.remove('nav-open');
  if (tabId === 'upgrades') loadUpgradeStatus();
}

async function loadUpgradeStatus() {
  const res = await apiJson('/api/v1/system/upgrades/status');
  if (res.status !== 'ok') {
    const errText = String(res.error || '');
    const isAuth = /unauthorized|forbidden|sign in/i.test(errText);
    const badge = $('upg-active-badge');
    if (badge) {
      badge.textContent = isAuth ? 'Authentication Required' : 'Unknown';
      badge.className = 'zcms-badge zcms-badge-warn';
    }
    if ($('upg-active-meta')) {
      const hint = !state.authStatus?.has_admin
        ? ' Complete Setup Admin first or run in local loopback dev mode.'
        : ' Sign in as a Super Admin to inspect upgrade controls.';
      $('upg-active-meta').textContent = (errText || 'Super Admin access required to view upgrade controls.') + (isAuth ? hint : '');
    }
    return;
  }
  state.upgradeStatus = res;
  state.pendingRestartVersion = res.pending_restart_version || null;
  renderUpgrades();
}

function renderUpgrades() {
  const st = state.upgradeStatus;
  if (!st) return;
  if ($('upg-active-badge')) {
    $('upg-active-badge').textContent = `v${st.active_version}`;
    $('upg-active-badge').className = 'zcms-badge zcms-badge-ok';
  }
  const pendingVer = st.pending_restart_version || state.pendingRestartVersion || null;
  const restartBanner = $('upg-restart-banner');
  if (restartBanner) {
    if (pendingVer) {
      restartBanner.classList.remove('is-hidden');
      const isContainer = st.runtime_mode === 'container';
      if ($('upg-restart-msg')) {
        $('upg-restart-msg').textContent = isContainer
          ? `Binary v${pendingVer} is staged. Pull the new image and run docker restart zeeml-cms to activate it.`
          : `Binary v${pendingVer} is installed on disk, while the running server is still v${st.active_version}. Restart now to activate it.`;
      }
      if ($('upg-restart-btn')) $('upg-restart-btn').classList.toggle('is-hidden', isContainer);
    } else {
      restartBanner.classList.add('is-hidden');
    }
  }
  if ($('upg-preflight-btn')) $('upg-preflight-btn').classList.toggle('is-hidden', Boolean(pendingVer));
  if (pendingVer) {
    $('upg-preflight-card')?.classList.add('is-hidden');
    if ($('upg-apply-btn')) $('upg-apply-btn').disabled = true;
  }
  if ($('upg-active-meta')) {
    $('upg-active-meta').innerHTML = `
      <div><strong>Engine:</strong> ZeeML CMS v${escapeAttr(st.active_version)}</div>
      <div><strong>Database Schema:</strong> v${escapeAttr(String(st.db_schema_version || 1))}</div>
      <div><strong>Runtime:</strong> ${escapeAttr(st.runtime_mode || 'native')} (${escapeAttr(st.platform_key || 'unknown')})</div>
      <div><strong>Last Checked:</strong> ${escapeAttr(formatEpoch(st.last_checked_epoch))}</div>
    `;
  }
  if ($('upg-channel')) $('upg-channel').value = st.channel || 'stable';
  if ($('upg-check-mode')) $('upg-check-mode').value = st.check_mode || 'manual';
  if ($('upg-manifest-url')) $('upg-manifest-url').value = st.manifest_url || '';

  const rel = st.latest_release;
  const badge = $('upg-latest-badge');
  const meta = $('upg-latest-meta');
  const hiList = $('upg-latest-highlights');
  if (pendingVer) {
    badge.textContent = `v${pendingVer} Staged · Restart Required`;
    badge.className = 'zcms-badge zcms-badge-warn';
    meta.innerHTML = `<strong>v${escapeAttr(pendingVer)}</strong> is already installed on disk and waiting for restart. Click <strong>Restart Server Now</strong> above to activate it before starting another upgrade.`;
    if (hiList && rel) {
      hiList.innerHTML = (rel.highlights || []).map((h) => `<li style="cursor:default">• ${escapeAttr(h)}</li>`).join('');
    }
  } else if (rel) {
    if (st.upgrade_available) {
      badge.textContent = `v${rel.version} Available${rel.security_release ? ' · Security' : ''}`;
      badge.className = 'zcms-badge zcms-badge-warn';
      meta.innerHTML = `Signed Ed25519 release <strong>v${escapeAttr(rel.version)}</strong> (${escapeAttr(rel.released_at)}). Click <strong>Run Pre-Flight Check</strong> to inspect compatibility before upgrading.`;
    } else {
      badge.textContent = (st.active_version && st.active_version !== rel.version)
        ? `Up to Date (Active v${st.active_version} · Feed v${rel.version})`
        : `Up to Date (v${rel.version})`;
      badge.className = 'zcms-badge zcms-badge-ok';
      meta.innerHTML = `You are running the latest verified release on the <strong>${escapeAttr(st.channel)}</strong> channel.`;
    }
    if (hiList) {
      hiList.innerHTML = (rel.highlights || []).map((h) => `<li style="cursor:default">• ${escapeAttr(h)}</li>`).join('');
    }
  } else {
    badge.textContent = 'Not Checked';
    badge.className = 'zcms-badge zcms-badge-subtle';
    meta.innerHTML = 'Click <strong>Check for Updates</strong> to fetch and verify the signed ZeeML release manifest.';
    if (hiList) hiList.innerHTML = '';
  }

  const snaps = st.snapshots || [];
  if ($('upg-snapshots-body')) {
    $('upg-snapshots-body').innerHTML = snaps.length
      ? snaps.map((s) => `<tr>
          <td><code>${escapeAttr(s.id)}</code></td>
          <td>${escapeAttr(formatEpoch(s.created_at_epoch))}</td>
          <td>v${escapeAttr(s.from_version)} → v${escapeAttr(s.to_version)}</td>
          <td>${Math.round((s.db_size_bytes || 0) / 1024)} KB</td>
          <td><button type="button" class="zcms-btn zcms-btn-danger" data-upg-rollback="${escapeAttr(s.id)}">Rollback</button></td>
        </tr>`).join('')
      : '<tr><td colspan="5" class="zcms-muted">No pre-upgrade snapshots yet. A snapshot is automatically created before every upgrade.</td></tr>';
    $('upg-snapshots-body').querySelectorAll('button[data-upg-rollback]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.upgRollback;
        if (!confirm(`Restore pre-upgrade snapshot "${id}"? This reverts cms.redb to its pre-upgrade state.`)) return;
        const r = await apiJson('/api/v1/system/upgrades/rollback', { method: 'POST', body: JSON.stringify({ snapshot_id: id }) });
        if (r.status === 'ok') {
          const msg = r.message || 'Pre-upgrade snapshot restored. Restart ZeeML CMS to complete rollback.';
          setUpgradeAlert(msg, true);
          showToast(msg, 'ok');
        } else {
          const err = r.error || 'Rollback failed';
          setUpgradeAlert(err);
          showToast(err, 'error');
        }
        await loadUpgradeStatus();
      });
    });
  }
}

function renderPreflightReport(report) {
  state.preflightReport = report;
  state.upgradeDecisions = {};
  const card = $('upg-preflight-card');
  if (!card) return;
  card.classList.remove('is-hidden');
  $('upg-preflight-summary').textContent = report.summary || '';
  const badge = $('upg-preflight-badge');
  const conflicts = report.conflicts || [];
  badge.textContent = conflicts.length ? `${conflicts.length} Item(s) to Review` : '0 Conflicts · Safe';
  badge.className = conflicts.some((c) => c.severity === 'critical')
    ? 'zcms-badge zcms-badge-warn'
    : 'zcms-badge zcms-badge-ok';

  if (report.container_instructions) {
    $('upg-container-box')?.classList.remove('is-hidden');
    if ($('upg-container-cmd')) $('upg-container-cmd').textContent = report.container_instructions;
  } else {
    $('upg-container-box')?.classList.add('is-hidden');
  }

  const list = $('upg-conflicts-list');
  if (!conflicts.length) {
    list.innerHTML = '<div style="padding:.75rem;border:1px solid #bbf7d0;background:#f0fdf4;border-radius:8px;color:#166534">No conflicts detected. Your database, content types, and custom theme are 100% compatible with this release.</div>';
  } else {
    list.innerHTML = conflicts.map((c) => {
      state.upgradeDecisions[c.id] = c.default_decision || 'accept_fix';
      const sevColor = c.severity === 'critical' ? '#b91c1c' : c.severity === 'warning' ? '#b45309' : '#1d4ed8';
      return `<div style="padding:.8rem;border:1px solid var(--border);border-left:4px solid ${sevColor};border-radius:8px;background:#fff">
        <div class="zcms-row-between">
          <strong>${escapeAttr(c.title)}</strong>
          <span class="zcms-badge zcms-badge-subtle">${escapeAttr(c.severity.toUpperCase())} · ${escapeAttr(c.affected_target)}</span>
        </div>
        <p class="zcms-muted" style="margin:.35rem 0;font-size:13px">${escapeAttr(c.plain_explanation)}</p>
        <div style="font-size:12px;margin:.35rem 0"><strong>Recommended Fix:</strong> ${escapeAttr(c.recommended_fix)}</div>
        <div class="zcms-btn-group" style="margin-top:.5rem">
          <label style="display:inline-flex;align-items:center;gap:.35rem;font-size:13px">
            <input type="radio" name="dec-${escapeAttr(c.id)}" value="accept_fix" data-conflict-id="${escapeAttr(c.id)}" ${c.default_decision === 'accept_fix' ? 'checked' : ''} ${c.auto_fixable ? '' : 'disabled'}>
            <strong>Accept &amp; Fix (Recommended)</strong>
          </label>
          <label style="display:inline-flex;align-items:center;gap:.35rem;font-size:13px;margin-left:.75rem">
            <input type="radio" name="dec-${escapeAttr(c.id)}" value="reject" data-conflict-id="${escapeAttr(c.id)}" ${c.default_decision === 'reject' ? 'checked' : ''}>
            Reject
          </label>
        </div>
      </div>`;
    }).join('');
    list.querySelectorAll('input[data-conflict-id]').forEach((inp) => {
      inp.addEventListener('change', () => {
        state.upgradeDecisions[inp.dataset.conflictId] = inp.value;
      });
    });
  }
  if ($('upg-apply-btn')) $('upg-apply-btn').disabled = !report.can_apply_automatically || Boolean(state.pendingRestartVersion);
}

function wireEvents() {
  document.querySelectorAll('.zcms-nav-item').forEach((item) => {
    item.addEventListener('click', () => {
      const grp = item.closest('.zcms-nav-group');
      if (grp) {
        const wasOpen = grp.classList.contains('is-open');
        const hasActiveChild = Boolean(grp.querySelector('.zcms-tab.is-active'));
        if (wasOpen && hasActiveChild) {
          grp.classList.remove('is-open');
          item.setAttribute('aria-expanded', 'false');
          return;
        }
        grp.classList.add('is-open');
        item.setAttribute('aria-expanded', 'true');
        navigateTo(item.dataset.defaultTab || 'home');
      } else {
        navigateTo(item.dataset.defaultTab || 'home');
      }
    });
  });
  document.querySelectorAll('.zcms-tab').forEach((tab) => {
    tab.addEventListener('click', () => navigateTo(tab.dataset.tab));
  });
  document.querySelectorAll('button[data-jump-tab]').forEach((btn) => {
    btn.addEventListener('click', () => navigateTo(btn.dataset.jumpTab));
  });
  $('zcms-menu-toggle')?.addEventListener('click', () => document.body.classList.toggle('nav-open'));
  $('zcms-nav-backdrop')?.addEventListener('click', () => document.body.classList.remove('nav-open'));

  document.querySelectorAll('.zcms-subtab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.zcms-subtab').forEach((b) => b.classList.remove('is-active'));
      btn.classList.add('is-active');
      state.previewMode = btn.dataset.preview;
      $('zcms-preview-frame').classList.toggle('is-hidden', state.previewMode !== 'html');
      $('zcms-preview-md').classList.toggle('is-hidden', state.previewMode !== 'md');
      $('zcms-preview-audit').classList.toggle('is-hidden', state.previewMode !== 'audit');
      syncAiVisibility();
    });
  });
  $('zcms-ai-detect-btn')?.addEventListener('click', runAiDetect);
  $('zcms-ai-refresh-btn')?.addEventListener('click', async () => {
    await loadAiStatus(true);
    showToast('Assistant status refreshed.', 'ok');
  });

  ['f-slug', 'f-collection', 'f-status', 'f-title', 'f-desc', 'f-robots', 'f-author', 'f-tags', 'f-og-image', 'f-og-alt', 'f-extra-json-ld', 'f-excerpt', 'f-locale', 'f-tgroup', 'f-publish-at', 'f-unpublish-at', 'f-template', 'f-ov-width', 'f-ov-color-mode', 'f-ov-type-scale', 'f-ov-schema', 'f-ov-hide-header', 'f-ov-hide-footer'].forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener(el.tagName === 'SELECT' || el.type === 'datetime-local' || el.type === 'checkbox' ? 'change' : 'input', () => {
      setDirty(true);
      if (id === 'f-collection') renderCustomFieldsEditor();
      if (id === 'f-template') {
        syncMetaFields();
        syncTemplateDropdowns();
      }
      updatePreview();
    });
  });
  $('zcms-apply-tpl-blocks')?.addEventListener('click', () => {
    if (!state.activeEntry) return;
    const tid = state.activeEntry.template_id || '';
    const tpl = (state.pageTemplates?.all || []).find((t) => t.id === tid);
    if (!tpl || !Array.isArray(tpl.starter_blocks) || !tpl.starter_blocks.length) return;
    if ((state.activeEntry.blocks || []).length > 0 && !window.confirm(`Replace current sections with the "${tpl.name}" starter blueprint?`)) return;
    state.activeEntry.blocks = JSON.parse(JSON.stringify(tpl.starter_blocks));
    setDirty(true);
    renderBlocksEditor();
    updatePreview();
    showToast(`Loaded "${tpl.name}" blueprint.`, 'ok');
  });
  $('pt-reset-btn')?.addEventListener('click', () => {
    ['pt-id', 'pt-name', 'pt-desc', 'pt-width', 'pt-css', 'pt-header-html', 'pt-footer-html'].forEach((id) => { if ($(id)) $(id).value = ''; });
    if ($('pt-archetype')) $('pt-archetype').value = 'standard';
    ['pt-schema', 'pt-color-mode', 'pt-type-scale'].forEach((id) => { if ($(id)) $(id).value = ''; });
    if ($('pt-hide-header')) $('pt-hide-header').checked = false;
    if ($('pt-hide-footer')) $('pt-hide-footer').checked = false;
  });
  $('pt-save-btn')?.addEventListener('click', async () => {
    const w = Number($('pt-width')?.value || 0);
    const tpl = {
      id: ($('pt-id')?.value || '').trim().toLowerCase(),
      name: ($('pt-name')?.value || '').trim(),
      description: ($('pt-desc')?.value || '').trim(),
      archetype: $('pt-archetype')?.value || 'standard',
      schema_type: $('pt-schema')?.value || null,
      overrides: {
        max_width_px: w > 0 ? w : null,
        color_mode: $('pt-color-mode')?.value || null,
        type_scale: $('pt-type-scale')?.value || null,
        hide_header: $('pt-hide-header')?.checked ? true : null,
        hide_footer: $('pt-hide-footer')?.checked ? true : null,
        schema_type: $('pt-schema')?.value || null
      },
      starter_blocks: [],
      scoped_css: $('pt-css')?.value || '',
      wrapper_header_html: $('pt-header-html')?.value || '',
      wrapper_footer_html: $('pt-footer-html')?.value || '',
      is_builtin: false
    };
    const res = await apiJson('/api/v1/page-templates', { method: 'POST', body: JSON.stringify(tpl) });
    if (res.status === 'ok') {
      showToast(`Saved custom layout "${tpl.name}"`, 'ok');
      await refreshAll();
    } else {
      showToast(res.error || 'Could not save custom layout', 'error');
    }
  });

  // P2 Content Manager Table, Filters, Pagination, Bulk Actions & Scheduler
  ['cm-search', 'cm-col-filter', 'cm-status-filter', 'cm-locale-filter', 'cm-sort', 'cm-page-size'].forEach((id) => {
    $(id)?.addEventListener($(id).tagName === 'SELECT' ? 'change' : 'input', () => {
      state.cmPage = 1;
      renderContentTable();
    });
  });
  $('cm-prev-page')?.addEventListener('click', () => { if (state.cmPage > 1) { state.cmPage--; renderContentTable(); } });
  $('cm-next-page')?.addEventListener('click', () => { state.cmPage++; renderContentTable(); });
  $('cm-col-toggles')?.querySelectorAll('input[data-cm-col]').forEach((cb) => {
    cb.addEventListener('change', () => {
      state.cmVisibleCols[cb.dataset.cmCol] = cb.checked;
      renderContentTable();
    });
  });
  $('cm-select-all')?.addEventListener('change', () => {
    const checked = $('cm-select-all').checked;
    $('cm-table-body')?.querySelectorAll('input[data-cm-chk]').forEach((cb) => {
      cb.checked = checked;
      if (checked) state.cmSelected.add(cb.dataset.cmChk);
      else state.cmSelected.delete(cb.dataset.cmChk);
    });
    const n = state.cmSelected.size;
    $('cm-bulk-bar')?.classList.toggle('is-hidden', n === 0);
    if ($('cm-selected-count')) $('cm-selected-count').textContent = `${n} selected`;
  });
  document.querySelectorAll('button[data-cm-bulk]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const slugs = Array.from(state.cmSelected);
      if (!slugs.length) return;
      const action = btn.dataset.cmBulk;
      const res = await apiJson('/api/v1/entries/bulk', {
        method: 'POST',
        body: JSON.stringify({ action, slugs })
      });
      if (res.status === 'ok') {
        state.cmSelected.clear();
        if ($('cm-select-all')) $('cm-select-all').checked = false;
        showToast(`Bulk ${action}: ${res.affected} updated${res.skipped ? `, ${res.skipped} skipped` : ''}`);
        await refreshAll();
      } else {
        showToast(res.error || 'Bulk action failed');
      }
    });
  });
  $('cm-run-scheduler')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/scheduler/run', { method: 'POST', body: '{}' });
    if (res.status === 'ok') {
      showToast(`Scheduler checked: ${res.published} published, ${res.unpublished} unpublished`);
      await refreshAll();
    } else {
      showToast(res.error || 'Scheduler run failed');
    }
  });
  $('cm-new-entry')?.addEventListener('click', () => {
    document.querySelector('.zcms-tab[data-tab="editor"]')?.click();
    $('zcms-new-entry')?.click();
  });

  // P2 i18n Add Translation helper
  $('zcms-add-translation')?.addEventListener('click', () => {
    if (!state.activeEntry) return;
    syncMetaFields();
    const targetLocale = prompt('Enter target locale code (e.g. es, fr, de, hi, ja):', 'es');
    if (!targetLocale || !targetLocale.trim()) return;
    const loc = targetLocale.trim().toLowerCase().replace(/[^a-z0-9-]/g, '');
    if (!loc) return;
    const grp = state.activeEntry.translation_group || state.activeEntry.slug.replace(/^\/+/, '').replace(/\//g, '-') || 'home';
    const baseSlug = state.activeEntry.slug === '/' ? '' : state.activeEntry.slug;
    const newSlug = `/${loc}${baseSlug}`;
    const copy = JSON.parse(JSON.stringify(state.activeEntry));
    copy.id = `entry_${Date.now()}`;
    copy.slug = newSlug;
    copy.seo.canonical_path = newSlug;
    copy.locale = loc;
    copy.translation_group = grp;
    copy.status = 'draft';
    state.activeEntry = copy;
    state.originalSlug = null;
    $('f-slug').value = copy.slug;
    $('f-status').value = copy.status;
    $('f-locale').value = copy.locale;
    $('f-tgroup').value = copy.translation_group;
    $('zcms-editor-heading').textContent = `New Translation (${loc}) ${copy.slug}`;
    setDirty(true);
    updatePreview();
    showToast(`Drafted ${loc} translation in group "${grp}" — click Save & Publish`);
  });

  document.querySelectorAll('#tab-home button[data-jump-tab]').forEach((b) => {
    b.addEventListener('click', () => document.querySelector(`.zcms-tab[data-tab="${b.dataset.jumpTab}"]`)?.click());
  });

  // P1 Team Users & Profile Password
  $('u-create-btn')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify({
        name: $('u-name').value.trim(),
        email: $('u-email').value.trim(),
        password: $('u-password').value,
        role: $('u-role').value
      })
    });
    if (res.status === 'ok') {
      $('u-name').value = '';
      $('u-email').value = '';
      $('u-password').value = '';
      showToast(`Created user ${res.user.email} (${res.user.role})`);
      await refreshAll();
    } else {
      showToast(res.error || 'Failed creating user');
    }
  });

  $('me-change-pw-btn')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/auth/me/password', {
      method: 'POST',
      body: JSON.stringify({
        current_password: $('me-cur-pw').value,
        new_password: $('me-new-pw').value
      })
    });
    if (res.status === 'ok') {
      $('me-cur-pw').value = '';
      $('me-new-pw').value = '';
      showToast('Password updated');
    } else {
      showToast(res.error || 'Password update failed');
    }
  });

  // P1 Content-Type Schema Builder
  $('sc-add-field-btn')?.addEventListener('click', () => {
    state.schemaFieldsDraft.push({ name: '', label: '', field_type: 'text', required: false, unique: false, private: false, enum_options: [] });
    renderSchemaFieldsDraft();
  });
  $('sc-reset-btn')?.addEventListener('click', () => {
    $('sc-id').value = '';
    $('sc-name').value = '';
    $('sc-desc').value = '';
    state.schemaFieldsDraft = [{ name: 'title_short', label: 'Short Title', field_type: 'text', required: true, unique: false, private: false, enum_options: [] }];
    renderSchemaFieldsDraft();
  });
  $('sc-save-btn')?.addEventListener('click', async () => {
    const schema = {
      id: $('sc-id').value.trim().toLowerCase(),
      display_name: $('sc-name').value.trim(),
      description: $('sc-desc').value.trim(),
      is_single_type: Boolean($('sc-single')?.checked),
      default_template_id: ($('sc-default-template')?.value || '').trim() || null,
      fields: (state.schemaFieldsDraft || []).map((f) => ({
        name: (f.name || '').trim().toLowerCase(),
        label: (f.label || '').trim(),
        field_type: f.field_type || 'text',
        required: Boolean(f.required),
        unique: Boolean(f.unique),
        private: Boolean(f.private),
        min_len: null,
        max_len: null,
        enum_options: f.field_type === 'enum' ? (f.enum_options || []) : [],
        relation_collection: f.field_type === 'relation' ? ((f.relation_collection || '').trim() || null) : null,
        relation_many: f.field_type === 'relation' ? Boolean(f.relation_many) : false,
        component_id: f.field_type === 'component' ? ((f.component_id || '').trim() || null) : null,
        allowed_components: f.field_type === 'dynamic_zone' ? (f.allowed_components || []) : [],
        condition: f.condition && f.condition.field ? f.condition : null
      }))
    };
    const res = await apiJson('/api/v1/schemas', { method: 'POST', body: JSON.stringify(schema) });
    if (res.status === 'ok') {
      showToast(`Saved content type "${schema.display_name}"`);
      await refreshAll();
    } else {
      showToast(res.error || 'Schema validation failed');
    }
  });

  // P1 Media Filter/View & Details/Replace Modal
  ['m-search', 'm-kind-filter', 'm-folder-filter', 'm-sort'].forEach((id) => {
    $(id)?.addEventListener($(id).tagName === 'SELECT' ? 'change' : 'input', renderMedia);
  });
  $('m-view-grid')?.addEventListener('click', () => {
    state.mediaView = 'grid';
    $('m-view-grid').classList.add('zcms-btn-primary');
    $('m-view-table').classList.remove('zcms-btn-primary');
    renderMedia();
  });
  $('m-view-table')?.addEventListener('click', () => {
    state.mediaView = 'table';
    $('m-view-table').classList.add('zcms-btn-primary');
    $('m-view-grid').classList.remove('zcms-btn-primary');
    renderMedia();
  });
  $('zcms-media-modal-close')?.addEventListener('click', () => $('zcms-media-modal')?.close());
  $('mm-save-meta')?.addEventListener('click', async () => {
    if (!state.editingMediaId) return;
    const res = await apiJson('/api/v1/media/update', {
      method: 'POST',
      body: JSON.stringify({
        id: state.editingMediaId,
        filename: $('mm-filename').value.trim(),
        folder: $('mm-folder').value.trim() || '/',
        alt: $('mm-alt').value.trim(),
        caption: $('mm-caption').value.trim()
      })
    });
    if (res.status === 'ok') {
      showToast('Media metadata updated');
      $('zcms-media-modal')?.close();
      await refreshAll();
    } else {
      showToast(res.error || 'Failed updating media');
    }
  });
  $('mm-replace-btn')?.addEventListener('click', () => {
    const file = $('mm-replace-file')?.files?.[0];
    if (!file || !state.editingMediaId) return showToast('Select a replacement image file first');
    const reader = new FileReader();
    reader.onload = async () => {
      const res = await apiJson('/api/v1/media/replace', {
        method: 'POST',
        body: JSON.stringify({ id: state.editingMediaId, mime: file.type, data_base64: reader.result })
      });
      if (res.status === 'ok') {
        showToast(`Replaced file in place (${res.asset.width}×${res.asset.height}, same URL)`);
        $('zcms-media-modal')?.close();
        await refreshAll();
      } else {
        showToast(res.error || 'File replacement failed');
      }
    };
    reader.readAsDataURL(file);
  });

  // P3 Media Import from URL & In-Browser Crop/WebP
  $('m-import-btn')?.addEventListener('click', async () => {
    const url = $('m-import-url')?.value.trim();
    if (!url) return showToast('Enter an image URL first');
    const res = await apiJson('/api/v1/media/import-url', {
      method: 'POST',
      body: JSON.stringify({
        url,
        alt: $('m-alt')?.value.trim() || 'Imported image',
        caption: $('m-caption')?.value.trim() || '',
        folder: $('m-folder')?.value.trim() || '/'
      })
    });
    if (res.status === 'ok') {
      $('m-import-url').value = '';
      showToast(`Imported ${res.asset.filename} (${res.asset.width}×${res.asset.height})`);
      await refreshAll();
    } else {
      showToast(res.error || 'Import failed');
    }
  });
  $('mm-crop-aspect')?.addEventListener('change', () => {
    const m = state.media.find((x) => x.id === state.editingMediaId);
    if (m) renderCropPreview(`${m.url}?v=${m.bytes_len}`);
  });
  $('mm-crop-apply')?.addEventListener('click', async () => {
    const canvas = $('mm-crop-canvas');
    if (!canvas || !state.editingMediaId || !canvas.width) return;
    const q = Number($('mm-crop-quality')?.value || 85) / 100;
    const dataUrl = canvas.toDataURL('image/webp', q);
    const res = await apiJson('/api/v1/media/replace', {
      method: 'POST',
      body: JSON.stringify({ id: state.editingMediaId, mime: 'image/webp', data_base64: dataUrl })
    });
    if (res.status === 'ok') {
      showToast(`Cropped & optimized WebP (${res.asset.width}×${res.asset.height})`);
      $('zcms-media-modal')?.close();
      await refreshAll();
    } else {
      showToast(res.error || 'Crop save failed');
    }
  });

  // P3 Reusable Components
  $('comp-add-field-btn')?.addEventListener('click', () => {
    state.compFieldsDraft.push({ name: '', label: '', field_type: 'text', required: false });
    renderComponents();
  });
  $('comp-save-btn')?.addEventListener('click', async () => {
    const comp = {
      id: $('comp-id').value.trim().toLowerCase(),
      display_name: $('comp-name').value.trim(),
      category: $('comp-cat').value.trim(),
      fields: (state.compFieldsDraft || []).map((f) => ({
        name: (f.name || '').trim().toLowerCase(),
        label: (f.label || '').trim(),
        field_type: 'text',
        required: Boolean(f.required)
      }))
    };
    const res = await apiJson('/api/v1/components', { method: 'POST', body: JSON.stringify(comp) });
    if (res.status === 'ok') {
      $('comp-id').value = '';
      $('comp-name').value = '';
      $('comp-cat').value = '';
      showToast(`Saved component "${comp.display_name}"`);
      await refreshAll();
    } else {
      showToast(res.error || 'Component validation failed');
    }
  });

  // P3 Public API Policy & SMTP
  $('pub-save-btn')?.addEventListener('click', async () => {
    const policy = {
      entries_read: Boolean($('pub-entries')?.checked),
      media_read: Boolean($('pub-media')?.checked),
      theme_layout_read: Boolean($('pub-theme')?.checked),
      schemas_read: Boolean($('pub-schemas')?.checked),
      seo_read: Boolean($('pub-seo')?.checked),
      forms_submit: Boolean($('pub-forms')?.checked)
    };
    const res = await apiJson('/api/v1/settings/public-permissions', { method: 'POST', body: JSON.stringify(policy) });
    if (res.status === 'ok') {
      showToast('Public API permissions policy saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed saving policy');
    }
  });
  $('smtp-save-btn')?.addEventListener('click', async () => {
    const smtp = {
      host: $('smtp-host').value.trim(),
      port: Number($('smtp-port').value) || 587,
      username: $('smtp-user').value.trim(),
      password: $('smtp-pass').value,
      from_email: $('smtp-from-email').value.trim(),
      from_name: $('smtp-from-name').value.trim(),
      use_tls: Boolean($('smtp-tls')?.checked),
      notify_on_form_submit: false,
      notify_to_email: ''
    };
    const res = await apiJson('/api/v1/settings/smtp', { method: 'POST', body: JSON.stringify(smtp) });
    if (res.status === 'ok') {
      $('smtp-pass').value = '';
      showToast('SMTP configuration saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed saving SMTP config');
    }
  });
  $('smtp-test-btn')?.addEventListener('click', async () => {
    const to = $('smtp-test-to').value.trim();
    if (!to) return showToast('Enter a test recipient email first');
    const res = await apiJson('/api/v1/settings/smtp/test', { method: 'POST', body: JSON.stringify({ to }) });
    if (res.status === 'ok') {
      showToast(`Test email sent (${res.latency_ms}ms)`);
    } else {
      showToast(res.error || 'SMTP test failed');
    }
  });

  // P4 Review Workflow transitions
  document.querySelectorAll('#zcms-workflow-bar button[data-wf-stage]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.activeEntry) return;
      const stage = btn.dataset.wfStage;
      const note = $('wf-note')?.value.trim() || '';
      const res = await apiJson('/api/v1/entries/workflow', {
        method: 'POST',
        body: JSON.stringify({ slug: state.activeEntry.slug, stage, note })
      });
      if (res.status === 'ok') {
        showToast(`Workflow stage updated to "${stage}"`);
        await refreshAll(state.activeEntry.slug);
      } else {
        showToast(res.error || 'Workflow transition failed');
      }
    });
  });

  // P4 Governance: Transfer Tokens, White-Label, Audit Logs & Diagnostic Snapshot
  $('tr-create-btn')?.addEventListener('click', async () => {
    const ttlVal = Number($('tr-ttl').value);
    const res = await apiJson('/api/v1/transfer-tokens', {
      method: 'POST',
      body: JSON.stringify({
        name: $('tr-name').value.trim(),
        description: $('tr-desc').value.trim(),
        scope: $('tr-scope').value,
        ttl_days: ttlVal > 0 ? ttlVal : null
      })
    });
    if (res.status === 'ok' && res.plain_token) {
      $('tr-name').value = '';
      $('tr-desc').value = '';
      $('zcms-new-tr-value').textContent = res.plain_token;
      $('zcms-new-tr-banner').classList.remove('is-hidden');
      showToast('Transfer token generated — copy it now');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed generating transfer token');
    }
  });
  $('zcms-copy-new-tr')?.addEventListener('click', () => {
    navigator.clipboard?.writeText($('zcms-new-tr-value')?.textContent || '');
    showToast('Copied transfer token');
  });
  $('wl-save-btn')?.addEventListener('click', async () => {
    const branding = {
      app_title: $('wl-title').value.trim() || 'ZeeML CMS',
      menu_logo_url: $('wl-menu-logo').value.trim() || null,
      auth_logo_url: $('wl-auth-logo').value.trim() || null
    };
    const res = await apiJson('/api/v1/settings/branding', { method: 'POST', body: JSON.stringify(branding) });
    if (res.status === 'ok') {
      state.branding = res.branding;
      applyBranding();
      showToast('White-label branding saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Branding validation failed');
    }
  });
  $('al-search')?.addEventListener('input', renderGovernance);
  $('al-refresh-btn')?.addEventListener('click', () => refreshAll());
  $('zcms-diag-btn')?.addEventListener('click', async () => {
    const data = await apiJson('/api/v1/system/diagnostic');
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadJsonFile(`zeeml-cms-diagnostic-${dateStr}.json`, data);
    showToast('Downloaded diagnostic snapshot');
  });

  $('zcms-entry-search')?.addEventListener('input', renderEntryList);
  $('zcms-entry-filter')?.addEventListener('change', renderEntryList);

  $('zcms-quickstart-btn')?.addEventListener('click', () => $('zcms-quickstart-modal')?.showModal());
  $('zcms-auth-badge')?.addEventListener('click', () => {
    if (!state.authStatus.has_admin) {
      showAuthOverlay('setup');
    } else {
      document.querySelector('.zcms-tab[data-tab="security"]')?.click();
    }
  });
  $('zcms-quickstart-close')?.addEventListener('click', () => $('zcms-quickstart-modal')?.close());
  $('zcms-open-setup-btn')?.addEventListener('click', () => showAuthOverlay('setup'));
  $('zcms-auth-dismiss')?.addEventListener('click', () => hideAuthOverlay());

  async function doSignOut() {
    await apiJson('/api/v1/auth/logout', { method: 'POST', body: '{}' });
    showToast('Signed out');
    await refreshAll();
  }
  $('zcms-signout-btn')?.addEventListener('click', doSignOut);
  $('zcms-security-signout-btn')?.addEventListener('click', doSignOut);

  $('zcms-auth-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const mode = $('zcms-auth-overlay').dataset.mode || 'login';
    const email = $('auth-email').value.trim();
    const password = $('auth-password').value;
    const name = $('auth-name').value.trim();
    const endpoint = mode === 'setup' ? '/api/v1/auth/setup' : '/api/v1/auth/login';
    const payload = mode === 'setup' ? { name, email, password } : { email, password };
    const res = await apiJson(endpoint, { method: 'POST', body: JSON.stringify(payload) });
    if (res.status === 'ok') {
      hideAuthOverlay();
      showToast(mode === 'setup' ? 'Super Admin created & signed in' : `Welcome back, ${res.user?.name || email}`);
      await refreshAll();
    } else {
      const errEl = $('zcms-auth-error');
      errEl.textContent = res.error || 'Authentication failed';
      errEl.classList.remove('is-hidden');
    }
  });

  $('tok-scope')?.addEventListener('change', () => {
    $('tok-custom-perms-wrap')?.classList.toggle('is-hidden', $('tok-scope').value !== 'custom');
  });

  $('tok-create-btn')?.addEventListener('click', async () => {
    const name = $('tok-name').value.trim();
    const description = $('tok-desc').value.trim();
    const scope = $('tok-scope').value;
    const ttlVal = Number($('tok-ttl').value);
    const permissions = scope === 'custom'
      ? [...$('tok-perms-checks').querySelectorAll('input[type="checkbox"]:checked')].map((cb) => cb.value)
      : [];
    const res = await apiJson('/api/v1/tokens', {
      method: 'POST',
      body: JSON.stringify({ name, description, scope, permissions, ttl_days: ttlVal > 0 ? ttlVal : null })
    });
    if (res.status === 'ok' && res.plain_token) {
      $('tok-name').value = '';
      $('tok-desc').value = '';
      $('zcms-new-token-value').textContent = res.plain_token;
      $('zcms-new-token-banner').classList.remove('is-hidden');
      showToast('API token generated — copy it now');
      await refreshAll();
    } else {
      showToast(res.error || 'Could not create API token');
    }
  });

  $('zcms-copy-new-token')?.addEventListener('click', () => {
    navigator.clipboard?.writeText($('zcms-new-token-value')?.textContent || '');
    showToast('Copied API token to clipboard');
  });

  $('w-add-header-btn')?.addEventListener('click', () => {
    state.webhookHeadersDraft.push({ key: '', value: '' });
    renderWebhookHeaderDrafts();
  });
  $('w-refresh-deliveries')?.addEventListener('click', () => refreshAll());

  $('zcms-backup-btn')?.addEventListener('click', async () => {
    const data = await apiJson('/api/v1/system/backup');
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadJsonFile(`zeeml-cms-backup-${dateStr}.json`, data);
    showToast('Downloaded full site JSON backup');
  });

  $('zcms-copy-api-snippet')?.addEventListener('click', () => {
    navigator.clipboard?.writeText($('zcms-headless-snippets')?.textContent || '');
    showToast('Copied API snippets');
  });

  $('zcms-copy-mcp-snippet')?.addEventListener('click', () => {
    navigator.clipboard?.writeText($('zcms-mcp-snippets')?.textContent || '');
    showToast('Copied MCP config');
  });

  $('zcms-test-form-btn')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/forms/submit', {
      method: 'POST',
      body: JSON.stringify({
        form_name: 'contact',
        name: 'Test Visitor',
        email: 'visitor@example.com',
        message: 'Sample contact message sent from Admin Studio.',
        source_slug: '/',
        _hp: ''
      })
    });
    if (res.status === 'ok') {
      showToast(`Test submission #${res.submission_id} added to inbox`);
      await refreshAll();
    } else {
      showToast(res.error || 'Test submission failed');
    }
  });

  $('l-logo-picker')?.addEventListener('change', () => {
    const v = $('l-logo-picker').value;
    if (v) { $('l-logo').value = v; syncAndPreviewLayout(); }
  });
  $('l-favicon-picker')?.addEventListener('change', () => {
    const v = $('l-favicon-picker').value;
    if (v) { $('l-favicon').value = v; syncAndPreviewLayout(); }
  });
  function syncAndPreviewLayout() {
    if (!state.layout) return;
    state.layout.brand_name = $('l-brand').value.trim() || 'ZeeML CMS';
    state.layout.header_style = $('l-header-style').value;
    state.layout.logo_url = $('l-logo').value.trim() || null;
    state.layout.favicon_url = $('l-favicon').value.trim() || null;
    state.layout.footer_text = $('l-footer-text').value;
    state.layout.custom_css = $('l-custom-css').value;
    if ($('l-custom-robots')) state.layout.custom_robots_txt = $('l-custom-robots').value;
    updatePreview();
  }
  ['l-brand', 'l-header-style', 'l-logo', 'l-favicon', 'l-footer-text', 'l-custom-css', 'l-custom-robots'].forEach((id) => {
    $(id)?.addEventListener($(id).tagName === 'SELECT' ? 'change' : 'input', syncAndPreviewLayout);
  });
  $('l-robots-ai-preset-btn')?.addEventListener('click', () => {
    const origin = (state.authStatus?.site_url || window.location.origin).replace(/\/+$/, '');
    const preset = [
      'User-agent: GPTBot',
      'Allow: /',
      '',
      'User-agent: ClaudeBot',
      'Allow: /',
      '',
      'User-agent: PerplexityBot',
      'Allow: /',
      '',
      'User-agent: Google-Extended',
      'Allow: /',
      '',
      'User-agent: *',
      'Allow: /',
      'Disallow: /admin',
      'Disallow: /api/',
      `Sitemap: ${origin}/sitemap.xml`,
      ''
    ].join('\n');
    if ($('l-custom-robots')) $('l-custom-robots').value = preset;
    if (state.layout) state.layout.custom_robots_txt = preset;
    showToast('AI crawler preset inserted — click Save Layout to publish');
  });

  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      $('zcms-save-entry')?.click();
    }
  });

  $('f-og-picker').addEventListener('change', () => {
    const opt = $('f-og-picker').selectedOptions[0];
    if (!opt || !opt.value) return;
    $('f-og-image').value = opt.value;
    if (opt.dataset.alt) $('f-og-alt').value = opt.dataset.alt;
    updatePreview();
  });

  $('zcms-add-block-btn').addEventListener('click', () => {
    if (!state.activeEntry) return;
    state.activeEntry.blocks.push(defaultBlock($('zcms-add-block-type').value));
    renderBlocksEditor();
    updatePreview();
  });

  $('zcms-new-entry').addEventListener('click', () => {
    const slug = `/post-${Date.now().toString().slice(-4)}`;
    const entry = {
      id: `entry_${Date.now()}`,
      collection: 'posts',
      slug,
      status: 'draft',
      seo: {
        title: 'New Article — ZeeML CMS Draft Post',
        description: 'Write a concise 110 to 160 character summary explaining what readers will learn from this article on your site.',
        canonical_path: slug,
        robots: null,
        og_image: null,
        og_image_alt: null
      },
      author: null,
      tags: [],
      excerpt: null,
      blocks: [defaultBlock('hero'), defaultBlock('rich_text')],
      published_at: new Date().toISOString(),
      updated_at: new Date().toISOString()
    };
    state.entries.push(entry);
    selectEntry(slug);
  });

  $('zcms-save-entry').addEventListener('click', async () => {
    if (!state.activeEntry) return;
    syncMetaFields();
    if (state.originalSlug && state.originalSlug !== '/' && state.originalSlug !== state.activeEntry.slug) {
      const doRename = window.confirm(
        `You changed the slug from "${state.originalSlug}" to "${state.activeEntry.slug}".\n\nClick OK to move the page and auto-create a 301 redirect (recommended for SEO), or Cancel to save as a separate copy.`
      );
      if (doRename) {
        await apiJson('/api/v1/entries/rename', {
          method: 'POST',
          body: JSON.stringify({ old_slug: state.originalSlug, new_slug: state.activeEntry.slug, create_redirect: true })
        });
      }
    }
    const res = await apiJson('/api/v1/entries', {
      method: 'POST',
      body: JSON.stringify(state.activeEntry)
    });
    if (res.status === 'ok') {
      setDirty(false);
      state.originalSlug = res.slug;
      showToast(`Saved ${res.slug} (Rev #${res.rev_id} · SEO ${res.audit.score}/100)`);
      await refreshAll(res.slug);
    } else {
      showToast((res.validation_errors || [res.error]).join('; '));
    }
  });

  $('zcms-delete-entry').addEventListener('click', async () => {
    if (!state.activeEntry || state.activeEntry.slug === '/') {
      showToast('Root "/" entry cannot be deleted');
      return;
    }
    await apiJson(`/api/v1/entries?slug=${encodeURIComponent(state.activeEntry.slug)}`, { method: 'DELETE' });
    showToast(`Deleted ${state.activeEntry.slug}`);
    await refreshAll('/');
  });

  $('l-add-nav').addEventListener('click', () => {
    if (!state.layout) return;
    state.layout.nav_links.push({ label: 'New Link', href: '/' });
    renderLayoutForm();
  });
  $('l-add-footer').addEventListener('click', () => {
    if (!state.layout) return;
    state.layout.footer_links.push({ label: 'Footer Link', href: '/' });
    renderLayoutForm();
  });
  $('zcms-save-layout').addEventListener('click', async () => {
    if (!state.layout) return;
    state.layout.brand_name = $('l-brand').value.trim() || 'ZeeML CMS';
    state.layout.header_style = $('l-header-style').value;
    state.layout.logo_url = $('l-logo').value.trim() || null;
    state.layout.favicon_url = $('l-favicon').value.trim() || null;
    state.layout.verification_meta = $('l-verify').value.trim() || null;
    state.layout.footer_text = $('l-footer-text').value;
    state.layout.custom_css = $('l-custom-css').value;
    if ($('l-custom-robots')) state.layout.custom_robots_txt = $('l-custom-robots').value;
    const res = await apiJson('/api/v1/layout', { method: 'POST', body: JSON.stringify(state.layout) });
    if (res.status === 'ok') {
      showToast('Global header, nav & footer saved');
      await refreshAll();
    } else {
      showToast((res.validation_errors || [res.error]).join('; '));
    }
  });

  $('zcms-save-theme').addEventListener('click', async () => {
    const theme = {
      name: $('t-name').value.trim() || 'custom',
      bg_surface: $('t-bg').value,
      bg_card: $('t-card').value,
      text_primary: $('t-text').value,
      text_muted: $('t-muted').value,
      accent: $('t-accent').value,
      accent_secondary: $('t-accent2')?.value || null,
      border: $('t-border').value,
      radius_px: Number($('t-radius').value) || 8,
      max_width_px: Number($('t-maxw').value) || 880,
      font_sans: $('t-font-sans').value,
      font_heading: $('t-font-heading').value,
      font_pairing: $('t-font-pairing')?.value || 'system-clean',
      color_mode: $('t-color-mode')?.value || 'light',
      type_scale: $('t-type-scale')?.value || 'balanced',
      heading_weight: Number($('t-h-weight')?.value) || 700,
      button_style: $('t-btn-style')?.value || 'solid',
      card_style: $('t-card-style')?.value || 'bordered',
      section_spacing: $('t-sec-spacing')?.value || 'balanced',
      hero_gradient: Boolean($('t-hero-grad')?.checked)
    };
    const res = await apiJson('/api/v1/theme', { method: 'POST', body: JSON.stringify(theme) });
    if (res.status === 'ok') {
      state.theme = res.theme;
      updateContrastBadge(theme.color_mode === 'dark' ? '#f8fafc' : theme.text_primary, theme.color_mode === 'dark' ? '#0b1120' : theme.bg_surface);
      showToast('Design system style saved');
      updatePreview();
    }
  });

  ['t-bg', 't-text', 't-color-mode', 't-font-pairing', 't-btn-style', 't-card-style', 't-hero-grad'].forEach((id) => {
    $(id)?.addEventListener('change', () => {
      const mode = $('t-color-mode')?.value || 'light';
      updateContrastBadge(mode === 'dark' ? '#f8fafc' : $('t-text').value, mode === 'dark' ? '#0b1120' : $('t-bg').value);
    });
  });

  $('sh-save-btn')?.addEventListener('click', async () => {
    const shell = {
      enabled: Boolean($('sh-enabled')?.checked),
      custom_header_html: $('sh-header')?.value || '',
      custom_footer_html: $('sh-footer')?.value || '',
      custom_css: $('sh-css')?.value || ''
    };
    const res = await apiJson('/api/v1/theme/shell', { method: 'POST', body: JSON.stringify(shell) });
    if (res.status === 'ok') {
      state.themeShell = res.shell;
      showToast('Custom HTML/CSS theme shell saved');
    } else {
      showToast(res.error || 'Failed saving custom shell');
    }
  });

  $('m-upload-btn').addEventListener('click', () => {
    const file = $('m-file').files?.[0];
    if (!file) return showToast('Select an image first');
    const reader = new FileReader();
    reader.onload = async () => {
      const res = await apiJson('/api/v1/media', {
        method: 'POST',
        body: JSON.stringify({
          filename: file.name,
          mime: file.type,
          alt: $('m-alt').value.trim() || file.name,
          caption: $('m-caption')?.value.trim() || '',
          folder: $('m-folder')?.value.trim() || '/',
          data_base64: reader.result
        })
      });
      if (res.status === 'ok') {
        showToast(`Uploaded ${res.asset.filename} (${res.asset.width}×${res.asset.height})`);
        $('m-alt').value = '';
        await refreshAll();
      } else {
        showToast(res.error || 'Upload failed');
      }
    };
    reader.readAsDataURL(file);
  });

  // P3 Media Import from URL & In-Browser Crop/WebP
  $('m-import-btn')?.addEventListener('click', async () => {
    const url = $('m-import-url')?.value.trim();
    if (!url) return showToast('Enter an image URL first');
    const res = await apiJson('/api/v1/media/import-url', {
      method: 'POST',
      body: JSON.stringify({
        url,
        alt: $('m-alt')?.value.trim() || 'Imported image',
        caption: $('m-caption')?.value.trim() || '',
        folder: $('m-folder')?.value.trim() || '/'
      })
    });
    if (res.status === 'ok') {
      $('m-import-url').value = '';
      showToast(`Imported ${res.asset.filename} (${res.asset.width}×${res.asset.height})`);
      await refreshAll();
    } else {
      showToast(res.error || 'Import failed');
    }
  });
  $('mm-crop-aspect')?.addEventListener('change', () => {
    const m = state.media.find((x) => x.id === state.editingMediaId);
    if (m) renderCropPreview(`${m.url}?v=${m.bytes_len}`);
  });
  $('mm-crop-apply')?.addEventListener('click', async () => {
    const canvas = $('mm-crop-canvas');
    if (!canvas || !state.editingMediaId || !canvas.width) return;
    const q = Number($('mm-crop-quality')?.value || 85) / 100;
    const dataUrl = canvas.toDataURL('image/webp', q);
    const res = await apiJson('/api/v1/media/replace', {
      method: 'POST',
      body: JSON.stringify({ id: state.editingMediaId, mime: 'image/webp', data_base64: dataUrl })
    });
    if (res.status === 'ok') {
      showToast(`Cropped & optimized WebP (${res.asset.width}×${res.asset.height})`);
      $('zcms-media-modal')?.close();
      await refreshAll();
    } else {
      showToast(res.error || 'Crop save failed');
    }
  });

  // P3 Reusable Components
  $('comp-add-field-btn')?.addEventListener('click', () => {
    state.compFieldsDraft.push({ name: '', label: '', field_type: 'text', required: false });
    renderComponents();
  });
  $('comp-save-btn')?.addEventListener('click', async () => {
    const comp = {
      id: $('comp-id').value.trim().toLowerCase(),
      display_name: $('comp-name').value.trim(),
      category: $('comp-cat').value.trim(),
      fields: (state.compFieldsDraft || []).map((f) => ({
        name: (f.name || '').trim().toLowerCase(),
        label: (f.label || '').trim(),
        field_type: 'text',
        required: Boolean(f.required)
      }))
    };
    const res = await apiJson('/api/v1/components', { method: 'POST', body: JSON.stringify(comp) });
    if (res.status === 'ok') {
      $('comp-id').value = '';
      $('comp-name').value = '';
      $('comp-cat').value = '';
      showToast(`Saved component "${comp.display_name}"`);
      await refreshAll();
    } else {
      showToast(res.error || 'Component validation failed');
    }
  });

  // P3 Public API Policy & SMTP
  $('pub-save-btn')?.addEventListener('click', async () => {
    const policy = {
      entries_read: Boolean($('pub-entries')?.checked),
      media_read: Boolean($('pub-media')?.checked),
      theme_layout_read: Boolean($('pub-theme')?.checked),
      schemas_read: Boolean($('pub-schemas')?.checked),
      seo_read: Boolean($('pub-seo')?.checked),
      forms_submit: Boolean($('pub-forms')?.checked)
    };
    const res = await apiJson('/api/v1/settings/public-permissions', { method: 'POST', body: JSON.stringify(policy) });
    if (res.status === 'ok') {
      showToast('Public API permissions policy saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed saving policy');
    }
  });
  $('smtp-save-btn')?.addEventListener('click', async () => {
    const smtp = {
      host: $('smtp-host').value.trim(),
      port: Number($('smtp-port').value) || 587,
      username: $('smtp-user').value.trim(),
      password: $('smtp-pass').value,
      from_email: $('smtp-from-email').value.trim(),
      from_name: $('smtp-from-name').value.trim(),
      use_tls: Boolean($('smtp-tls')?.checked),
      notify_on_form_submit: false,
      notify_to_email: ''
    };
    const res = await apiJson('/api/v1/settings/smtp', { method: 'POST', body: JSON.stringify(smtp) });
    if (res.status === 'ok') {
      $('smtp-pass').value = '';
      showToast('SMTP configuration saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed saving SMTP config');
    }
  });
  $('smtp-test-btn')?.addEventListener('click', async () => {
    const to = $('smtp-test-to').value.trim();
    if (!to) return showToast('Enter a test recipient email first');
    const res = await apiJson('/api/v1/settings/smtp/test', { method: 'POST', body: JSON.stringify({ to }) });
    if (res.status === 'ok') {
      showToast(`Test email sent (${res.latency_ms}ms)`);
    } else {
      showToast(res.error || 'SMTP test failed');
    }
  });

  // P4 Review Workflow transitions
  document.querySelectorAll('#zcms-workflow-bar button[data-wf-stage]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.activeEntry) return;
      const stage = btn.dataset.wfStage;
      const note = $('wf-note')?.value.trim() || '';
      const res = await apiJson('/api/v1/entries/workflow', {
        method: 'POST',
        body: JSON.stringify({ slug: state.activeEntry.slug, stage, note })
      });
      if (res.status === 'ok') {
        showToast(`Workflow stage updated to "${stage}"`);
        await refreshAll(state.activeEntry.slug);
      } else {
        showToast(res.error || 'Workflow transition failed');
      }
    });
  });

  // P4 Governance: Transfer Tokens, White-Label, Audit Logs & Diagnostic Snapshot
  $('tr-create-btn')?.addEventListener('click', async () => {
    const ttlVal = Number($('tr-ttl').value);
    const res = await apiJson('/api/v1/transfer-tokens', {
      method: 'POST',
      body: JSON.stringify({
        name: $('tr-name').value.trim(),
        description: $('tr-desc').value.trim(),
        scope: $('tr-scope').value,
        ttl_days: ttlVal > 0 ? ttlVal : null
      })
    });
    if (res.status === 'ok' && res.plain_token) {
      $('tr-name').value = '';
      $('tr-desc').value = '';
      $('zcms-new-tr-value').textContent = res.plain_token;
      $('zcms-new-tr-banner').classList.remove('is-hidden');
      showToast('Transfer token generated — copy it now');
      await refreshAll();
    } else {
      showToast(res.error || 'Failed generating transfer token');
    }
  });
  $('zcms-copy-new-tr')?.addEventListener('click', () => {
    navigator.clipboard?.writeText($('zcms-new-tr-value')?.textContent || '');
    showToast('Copied transfer token');
  });
  $('wl-save-btn')?.addEventListener('click', async () => {
    const branding = {
      app_title: $('wl-title').value.trim() || 'ZeeML CMS',
      menu_logo_url: $('wl-menu-logo').value.trim() || null,
      auth_logo_url: $('wl-auth-logo').value.trim() || null
    };
    const res = await apiJson('/api/v1/settings/branding', { method: 'POST', body: JSON.stringify(branding) });
    if (res.status === 'ok') {
      state.branding = res.branding;
      applyBranding();
      showToast('White-label branding saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Branding validation failed');
    }
  });
  $('al-search')?.addEventListener('input', renderGovernance);
  $('al-refresh-btn')?.addEventListener('click', () => refreshAll());
  $('zcms-diag-btn')?.addEventListener('click', async () => {
    const data = await apiJson('/api/v1/system/diagnostic');
    const dateStr = new Date().toISOString().slice(0, 10);
    downloadJsonFile(`zeeml-cms-diagnostic-${dateStr}.json`, data);
    showToast('Downloaded diagnostic snapshot');
  });

  $('r-add-btn').addEventListener('click', async () => {
    const rule = {
      from_path: $('r-from').value.trim(),
      to_path: $('r-to').value.trim(),
      status_code: Number($('r-code').value)
    };
    const res = await apiJson('/api/v1/redirects', { method: 'POST', body: JSON.stringify(rule) });
    if (res.status === 'ok') {
      $('r-from').value = '';
      $('r-to').value = '';
      showToast('Redirect saved');
      await refreshAll();
    } else {
      showToast(res.error || 'Invalid redirect');
    }
  });

  $('zcms-refresh-health').addEventListener('click', () => refreshAll());
  $('zcms-refresh-pulse').addEventListener('click', () => refreshAll());
  $('zcms-connect-live-seo')?.addEventListener('click', async () => {
    const wiz = $('zcms-seo-wizard');
    if (!wiz) return;
    const opening = wiz.style.display === 'none';
    wiz.style.display = opening ? 'block' : 'none';
    if (opening && !state.seoSnippets) {
      const res = await apiJson('/api/v1/seo/setup-snippets');
      if (res.status === 'ok') {
        state.seoSnippets = res.snippets || {};
      }
    }
    if (opening) renderSeoWizardSnippet();
  });
  $('zcms-close-seo-wizard')?.addEventListener('click', () => {
    const wiz = $('zcms-seo-wizard');
    if (wiz) wiz.style.display = 'none';
  });
  document.querySelectorAll('#zcms-seo-wizard-tabs [data-seo-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#zcms-seo-wizard-tabs [data-seo-tab]').forEach((b) => b.classList.remove('is-selected'));
      btn.classList.add('is-selected');
      state.seoWizardTab = btn.dataset.seoTab;
      renderSeoWizardSnippet();
    });
  });
  $('zcms-copy-seo-snippet')?.addEventListener('click', async () => {
    const txt = $('zcms-seo-snippet-out')?.textContent || '';
    try {
      await navigator.clipboard.writeText(txt);
      showToast('Copied live SEO snippet');
    } catch (_) {
      showToast('Select and copy the snippet manually');
    }
  });
  $('zcms-gen-seo-token')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/tokens', {
      method: 'POST',
      body: JSON.stringify({
        name: 'SEO Live Log Ingest',
        description: 'Scoped crawler log ingestion for Cloudflare Worker or headless SDK',
        scope: 'custom',
        permissions: ['seo:ingest']
      })
    });
    if (res.status === 'ok' && res.plain_token) {
      state.seoIngestToken = res.plain_token;
      const b = $('zcms-seo-token-banner');
      if (b) {
        b.style.display = 'block';
        b.textContent = 'Created scoped seo:ingest token (can ONLY submit crawler logs; blocked from pages, media, and users). Copy it now — it is inserted below and shown once.';
      }
      renderSeoWizardSnippet();
      showToast('Scoped seo:ingest token created');
    } else {
      showToast(res.error || 'Could not create token (requires Super Admin)');
    }
  });
  $('zcms-sync-bot-ips')?.addEventListener('click', async () => {
    showToast('Syncing official bot IP ranges...');
    const res = await apiJson('/api/v1/seo/bot-ranges/refresh', { method: 'POST' });
    if (res.status === 'ok' && res.sync) {
      showToast(`Bot IP sync: ${res.sync.feeds_ok} feeds OK, ${res.sync.total_cidrs} CIDRs loaded`);
      await refreshAll();
    } else {
      showToast(res.error || 'Bot IP sync failed');
    }
  });
  $('zcms-log-sample').addEventListener('click', () => {
    $('zcms-log-input').value = [
      '66.249.66.1 - - [25/Dec/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"',
      '198.51.100.77 - - [25/Dec/2026:12:01:00 +0000] "GET /old-broken HTTP/1.1" 404 512 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"',
      '{"ClientIP":"23.98.142.177","ClientRequestURI":"/","EdgeResponseStatus":200,"ClientRequestUserAgent":"GPTBot/1.0"}'
    ].join('\n');
  });
  $('zcms-log-ingest').addEventListener('click', async () => {
    const raw_logs = $('zcms-log-input').value.trim();
    if (!raw_logs) return showToast('Paste access logs first');
    const res = await apiJson('/api/v1/seo/logs/ingest', {
      method: 'POST',
      body: JSON.stringify({ raw_logs })
    });
    if (res.status === 'ok') {
      showToast(`Imported ${res.ingested_crawler_events} verified/classified crawler events`);
      $('zcms-log-input').value = '';
      await refreshAll();
    }
  });

  $('zcms-save-integrations').addEventListener('click', async () => {
    const optStr = (id) => ($(id).value.trim() || null);
    const payload = {
      ga4_id: optStr('i-ga4'),
      gtm_id: optStr('i-gtm'),
      clarity_id: optStr('i-clarity'),
      plausible_domain: optStr('i-plausible-dom'),
      plausible_script_url: optStr('i-plausible-url'),
      cloudflare_beacon_token: optStr('i-cf-token'),
      umami_website_id: optStr('i-umami-id'),
      umami_script_url: optStr('i-umami-url'),
      bing_verification: optStr('i-bing'),
      indexnow_key: optStr('i-indexnow'),
      form_webhook_url: optStr('i-form-url'),
      respect_dnt: $('i-dnt').checked
    };
    const res = await apiJson('/api/v1/integrations', { method: 'POST', body: JSON.stringify(payload) });
    if (res.status === 'ok') {
      showToast('Integrations saved & validated');
      await refreshAll();
    } else {
      showToast((res.validation_errors || [res.error]).join('; '));
    }
  });

  $('w-add-btn').addEventListener('click', async () => {
    const name = $('w-name').value.trim();
    const url = $('w-url').value.trim();
    const events = [...$('w-events-checks').querySelectorAll('input[type="checkbox"]:checked')].map((cb) => cb.value);
    const secret = $('w-secret').value.trim();
    const headers = (state.webhookHeadersDraft || [])
      .map((h) => ({ key: h.key.trim(), value: h.value.trim() }))
      .filter((h) => h.key && h.value);
    const res = await apiJson('/api/v1/webhooks', {
      method: 'POST',
      body: JSON.stringify({ id: `wh_${Date.now()}`, name, url, events, secret, headers, enabled: true })
    });
    if (res.status === 'ok') {
      $('w-name').value = '';
      $('w-url').value = '';
      $('w-secret').value = '';
      state.webhookHeadersDraft = [];
      renderWebhookHeaderDrafts();
      showToast('Webhook registered');
      await refreshAll();
    } else {
      showToast(res.error || 'Invalid webhook');
    }
  });

  // Guided Template Wizard events
  $('wiz-goals').querySelectorAll('button[data-goal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('wiz-goals').querySelectorAll('button[data-goal]').forEach((b) => b.classList.remove('is-selected'));
      btn.classList.add('is-selected');
      state.wizardGoal = btn.dataset.goal;
      const defaults = GOAL_SECTION_DEFAULTS[state.wizardGoal] || ['hero', 'rich_text'];
      $('wiz-sections').querySelectorAll('input[type="checkbox"]').forEach((cb) => {
        cb.checked = defaults.includes(cb.value);
      });
      $('wiz-name').value = `My ${btn.textContent.split('/')[0].trim()} Template`;
    });
  });

  $('wiz-auto-harmony-btn').addEventListener('click', () => {
    const hex = $('wiz-brand-color').value || '#1e3a8a';
    state.wizardTheme = buildAutoHarmonyTheme(hex, `harmony-${hex.slice(1)}`);
    renderTemplates();
  renderPageLayouts();
  syncTemplateDropdowns();
    showToast(`Auto-harmonized palette from ${hex}`);
  });

  $('t-harmony-btn').addEventListener('click', () => {
    const hex = $('t-harmony-color').value || '#1e3a8a';
    state.theme = buildAutoHarmonyTheme(hex, `harmony-${hex.slice(1)}`);
    renderThemeForm();
    updatePreview();
    showToast(`Auto-harmonized palette from ${hex} — click Save Theme`);
  });

  async function runWizard(applyAfter) {
    const name = $('wiz-name').value.trim() || 'Custom Template';
    const brand = $('wiz-brand').value.trim() || 'My Site';
    const tagline = $('wiz-tagline').value.trim() || 'Fast, search-ready pages published cleanly from one lightweight binary.';
    const rawSlug = $('wiz-slug').value.trim() || '/';
    const slug = rawSlug.startsWith('/') ? rawSlug : `/${rawSlug}`;
    const id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || `custom-${Date.now()}`;
    const selected = [...$('wiz-sections').querySelectorAll('input[type="checkbox"]:checked')].map((cb) => cb.value);
    const blocks = (selected.length ? selected : ['hero']).map((t) => {
      const b = defaultBlock(t);
      if (t === 'hero') {
        b.heading = `${brand} — Built for Clarity & Speed`;
        b.subheading = tagline;
      }
      return b;
    });
    const seoTitle = `${brand} — ${name}`.slice(0, 62);
    const seoDesc = (tagline.length >= 110 ? tagline : `${tagline} Explore structured guides, features, and fast static pages built with ${brand}.`).slice(0, 158);

    const tpl = {
      id,
      name,
      category: state.wizardGoal.toUpperCase(),
      description: `Custom ${state.wizardGoal} template (${blocks.length} sections · ${state.wizardTheme.name}).`,
      theme: state.wizardTheme,
      sample_entry: {
        id: `entry_${id}`,
        collection: state.wizardGoal === 'blog' ? 'posts' : 'pages',
        slug,
        status: 'published',
        seo: { title: seoTitle, description: seoDesc, canonical_path: slug, robots: null, og_image: null, og_image_alt: null },
        author: brand,
        tags: [state.wizardGoal],
        excerpt: tagline,
        blocks,
        published_at: new Date().toISOString(),
        updated_at: new Date().toISOString()
      }
    };
    const saveRes = await apiJson('/api/v1/templates/custom', { method: 'POST', body: JSON.stringify(tpl) });
    if (saveRes.status !== 'ok') return showToast(saveRes.error || 'Could not save template');
    if (applyAfter) {
      await apiJson('/api/v1/templates/apply', {
        method: 'POST',
        body: JSON.stringify({ template_id: id, target_slug: slug })
      });
      showToast(`Built, saved & applied "${name}" to ${slug}`);
      await refreshAll(slug);
    } else {
      showToast(`Saved custom template "${name}"`);
      await refreshAll();
    }
  }

  $('wiz-save-only').addEventListener('click', () => runWizard(false));
  $('wiz-build-apply').addEventListener('click', () => runWizard(true));

  $('zcms-save-current-tpl').addEventListener('click', async () => {
    if (!state.activeEntry || !state.theme) return showToast('Open an entry in Editor first');
    syncMetaFields();
    const baseName = `${state.activeEntry.seo.title.slice(0, 28)} Copy`;
    const id = `saved-${Date.now().toString().slice(-6)}`;
    const tpl = {
      id,
      name: baseName,
      category: 'Saved',
      description: `Saved from ${state.activeEntry.slug} (${state.activeEntry.blocks.length} blocks).`,
      theme: state.theme,
      sample_entry: state.activeEntry
    };
    const res = await apiJson('/api/v1/templates/custom', { method: 'POST', body: JSON.stringify(tpl) });
    if (res.status === 'ok') {
      showToast(`Saved current page as template "${baseName}"`);
      await refreshAll();
    } else {
      showToast(res.error || 'Failed saving template');
    }
  });

  const setUpgradeAlert = (msg, isInfo = false) => {
    const box = $('upg-status-alert');
    if (!box) return;
    if (!msg) {
      box.classList.add('is-hidden');
      box.innerHTML = '';
      return;
    }
    const f = formatFriendlyError(msg);
    box.classList.remove('is-hidden');
    box.classList.toggle('is-info', isInfo);
    box.innerHTML = `${f.title ? `<strong>${escapeAttr(f.title)}:</strong> ` : ''}${escapeAttr(f.detail)}`;
  };
  $('upg-refresh-btn')?.addEventListener('click', () => { setUpgradeAlert(''); loadUpgradeStatus(); });
  $('upg-save-settings-btn')?.addEventListener('click', async () => {
    const channel = $('upg-channel').value;
    const check_mode = $('upg-check-mode').value;
    const res = await apiJson('/api/v1/system/upgrades/settings', {
      method: 'POST',
      body: JSON.stringify({ channel, check_mode })
    });
    if (res.status === 'ok') {
      setUpgradeAlert('');
      showToast('Upgrade controls saved', 'ok');
    } else {
      setUpgradeAlert(res.error || 'Could not save upgrade settings.');
      showToast(res.error || 'Could not save upgrade settings.', 'error');
    }
    await loadUpgradeStatus();
  });
  $('upg-check-btn')?.addEventListener('click', async () => {
    setUpgradeAlert('Checking the signed ZeeML release feed...', true);
    const res = await apiJson('/api/v1/system/upgrades/check', { method: 'POST', body: '{}' });
    if (res.status === 'ok') {
      setUpgradeAlert('');
      showToast(res.upgrade_available ? `Verified update v${res.latest_release?.version} is available! Click Run Pre-Flight Check to review.` : 'You are running the latest verified version.', 'ok');
      await loadUpgradeStatus();
    } else {
      const err = res.error || 'Could not reach the release feed. Check your internet connection or release URL.';
      setUpgradeAlert(err);
      showToast(err, 'error');
    }
  });
  $('upg-preflight-btn')?.addEventListener('click', async () => {
    const res = await apiJson('/api/v1/system/upgrades/preflight', { method: 'POST', body: '{}' });
    if (res.status === 'ok' && res.report) {
      setUpgradeAlert('');
      renderPreflightReport(res.report);
      showToast('Pre-flight compatibility check complete.', 'ok');
    } else {
      const err = res.error || 'Click Check for Updates first before running the pre-flight check.';
      setUpgradeAlert(err);
      showToast(err, 'error');
    }
  });
  $('upg-reject-all-btn')?.addEventListener('click', () => {
    $('upg-preflight-card')?.classList.add('is-hidden');
    setUpgradeAlert('Upgrade cancelled. Your site and database were not changed.', true);
    showToast('Upgrade rejected — zero changes were made.', 'warn');
  });
  $('upg-apply-btn')?.addEventListener('click', async () => {
    const decisions = state.upgradeDecisions || {};
    const res = await apiJson('/api/v1/system/upgrades/apply', {
      method: 'POST',
      body: JSON.stringify({ decisions })
    });
    if (res.status === 'ok' && res.result) {
      setUpgradeAlert(res.result.message, true);
      showToast(res.result.message || `Upgrade status: ${res.result.status}`, res.result.status === 'aborted' ? 'warn' : 'ok');
      $('upg-preflight-card')?.classList.add('is-hidden');
      if (res.result.binary_swapped || res.result.restart_required) {
        state.pendingRestartVersion = res.result.to_version || state.pendingRestartVersion || 'latest';
      }
      await loadUpgradeStatus();
    } else {
      const err = res.error || 'Upgrade could not be applied. Your site was not modified.';
      setUpgradeAlert(err);
      showToast(err, 'error');
    }
  });
  $('upg-restart-btn')?.addEventListener('click', async () => {
    const btn = $('upg-restart-btn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Restarting...';
    }
    const res = await apiJson('/api/v1/system/restart', { method: 'POST' });
    if (res.status !== 'ok') {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Restart Server Now';
      }
      setUpgradeAlert(res.error || 'Could not restart server automatically. Please restart ZeeML CMS manually.');
      return;
    }
    if (!res.restarting) {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Restart Server Now';
      }
      setUpgradeAlert(res.message || 'Restart ZeeML CMS manually to apply the update.', true);
      return;
    }
    setUpgradeAlert('Restarting server... waiting for the updated binary to come back online.', true);
    const prevVer = state.upgradeStatus?.active_version || '';
    for (let i = 0; i < 34; i += 1) {
      await new Promise((r) => setTimeout(r, 600));
      try {
        const health = await fetch('/api/v1/health', { cache: 'no-store' });
        if (health.ok) {
          const info = await health.json();
          if (i >= 2 || (info.version && info.version !== prevVer)) {
            window.location.reload();
            return;
          }
        }
      } catch (_) {}
    }
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Restart Server Now';
    }
    setUpgradeAlert('Server did not respond within 20 seconds. Refresh this page or check your server logs.');
  });

  $('zcms-import-tpl-file').addEventListener('change', () => {
    const file = $('zcms-import-tpl-file').files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        const res = await apiJson('/api/v1/templates/custom', { method: 'POST', body: JSON.stringify(parsed) });
        if (res.status === 'ok') {
          showToast(`Imported custom template "${parsed.name || parsed.id}"`);
          await refreshAll();
        } else {
          showToast(res.error || 'Template validation failed');
        }
      } catch (_) {
        showToast('Invalid template JSON file');
      }
      $('zcms-import-tpl-file').value = '';
    };
    reader.readAsText(file);
  });

  wireMigrateEvents();
}

const MIGRATE_SOURCE_META = {
  wordpress_wxr: {
    fileLabel: 'Upload WordPress / Squarespace WXR Export (.xml)',
    rawLabel: 'Or paste WXR XML content directly',
    accept: '.xml,text/xml,application/xml',
    multiple: false,
    cli: 'zeeml-cms migrate --from wordpress --input export.xml --dry-run'
  },
  wordpress_api: {
    urlLabel: 'WordPress Site URL (public /wp-json/wp/v2/*)',
    placeholder: 'https://oldsite.com',
    cli: 'zeeml-cms migrate --from wp-api --input https://oldsite.com --dry-run'
  },
  ghost_json: {
    fileLabel: 'Upload Ghost JSON Export (.json)',
    rawLabel: 'Or paste Ghost JSON export directly',
    accept: '.json,application/json',
    multiple: false,
    cli: 'zeeml-cms migrate --from ghost --input ghost-export.json --dry-run'
  },
  markdown: {
    fileLabel: 'Upload Markdown / MDX Files (.md, .mdx)',
    rawLabel: 'Or paste a single Markdown document directly',
    accept: '.md,.mdx,.markdown,text/markdown,text/plain',
    multiple: true,
    cli: 'zeeml-cms migrate --from markdown --input ./content --dry-run'
  },
  csv_json: {
    fileLabel: 'Upload CSV or JSON Export (.csv, .json)',
    rawLabel: 'Or paste CSV rows or JSON array directly',
    accept: '.csv,.json,text/csv,application/json',
    multiple: false,
    cli: 'zeeml-cms migrate --from csv --input webflow-export.csv --dry-run'
  },
  sitemap: {
    urlLabel: 'Sitemap XML URL (supports nested sitemapindex)',
    placeholder: 'https://oldsite.com/sitemap.xml',
    fileLabel: 'Or upload sitemap.xml / URL list file',
    rawLabel: 'Or paste sitemap XML / newline-separated URLs',
    accept: '.xml,.txt,text/xml,application/xml,text/plain',
    multiple: false,
    cli: 'zeeml-cms migrate --from sitemap --input https://oldsite.com/sitemap.xml --path-filter /blog/ --dry-run'
  }
};

function setMigrateAlert(msg, kind = 'error') {
  const el = $('mig-alert');
  if (!el) return;
  if (!msg) {
    el.classList.add('is-hidden');
    el.textContent = '';
    el.classList.remove('is-error', 'is-ok');
    return;
  }
  el.textContent = msg;
  el.classList.remove('is-hidden', 'is-error', 'is-ok');
  el.classList.add(kind === 'ok' ? 'is-ok' : 'is-error');
}

function updateMigrateStep(stepNum) {
  document.querySelectorAll('#mig-steps .zcms-mig-step').forEach((el) => {
    const n = Number(el.dataset.step);
    el.classList.toggle('is-active', n === stepNum);
    el.classList.toggle('is-done', n < stepNum);
  });
}

function selectMigrateSource(source) {
  const changed = state.migrate.source !== source;
  state.migrate.source = source;
  state.migrate.markdownFiles = [];
  state.migrate.customMapping = {};
  if (changed && $('mig-raw-input')) {
    $('mig-raw-input').value = '';
  }
  setMigrateAlert('');
  document.querySelectorAll('[data-mig-source]').forEach((btn) => {
    btn.classList.toggle('is-selected', btn.dataset.migSource === source);
  });
  const meta = MIGRATE_SOURCE_META[source] || MIGRATE_SOURCE_META.wordpress_wxr;
  const isWpApi = source === 'wordpress_api';
  const isSitemap = source === 'sitemap';
  const isCsvJson = source === 'csv_json';

  $('mig-url-group')?.classList.toggle('is-hidden', !(isWpApi || isSitemap));
  $('mig-file-group')?.classList.toggle('is-hidden', isWpApi);
  $('mig-path-filter-wrap')?.classList.toggle('is-hidden', !isSitemap);
  $('mig-include-pages-wrap')?.classList.toggle('is-hidden', !isWpApi);
  $('mig-mapper-box')?.classList.toggle('is-hidden', !isCsvJson);

  if (meta.urlLabel && $('mig-url-label')) $('mig-url-label').textContent = meta.urlLabel;
  if (meta.placeholder && $('mig-site-url')) $('mig-site-url').placeholder = meta.placeholder;
  if (meta.fileLabel && $('mig-file-label')) $('mig-file-label').textContent = meta.fileLabel;
  if (meta.rawLabel && $('mig-raw-label')) $('mig-raw-label').textContent = meta.rawLabel;
  if ($('mig-file-input')) {
    $('mig-file-input').accept = meta.accept || '';
    $('mig-file-input').multiple = Boolean(meta.multiple);
    $('mig-file-input').value = '';
  }
  const fm = $('mig-file-meta');
  if (fm) {
    fm.classList.add('is-hidden');
    fm.textContent = 'No file loaded';
  }
  if ($('mig-cli-snippet')) $('mig-cli-snippet').textContent = meta.cli || '';
  updateMigrateStep(2);
}

function sniffCsvHeadersClientSide(rawText) {
  const clean = String(rawText || '').replace(/^\uFEFF/, '').trim();
  if (!clean) return [];
  if (clean.startsWith('[') || clean.startsWith('{')) {
    try {
      const parsed = JSON.parse(clean);
      const arr = Array.isArray(parsed)
        ? parsed
        : (parsed.data || parsed.items || parsed.records || parsed.entries || parsed.posts || []);
      const first = arr[0];
      if (!first || typeof first !== 'object') return [];
      const obj = first.attributes && typeof first.attributes === 'object' ? first.attributes : first;
      return Object.keys(obj);
    } catch (_) {
      return [];
    }
  }
  const firstLine = clean.split(/\r?\n/)[0] || '';
  const cols = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < firstLine.length; i += 1) {
    const ch = firstLine[i];
    if (inQ) {
      if (ch === '"' && firstLine[i + 1] === '"') { cur += '"'; i += 1; }
      else if (ch === '"') inQ = false;
      else cur += ch;
    } else if (ch === '"') {
      inQ = true;
    } else if (ch === ',') {
      cols.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim() || cols.length > 0) cols.push(cur.trim());
  return cols.filter(Boolean);
}

function populateCsvMapper(headers, mapping = null) {
  state.migrate.detectedHeaders = headers || [];
  const keys = ['title', 'slug', 'body', 'description', 'status', 'published_at', 'tags', 'author', 'og_image', 'old_url'];
  keys.forEach((k) => {
    const sel = $(`mig-map-${k}`);
    if (!sel) return;
    const prevVal = mapping && mapping[k] ? mapping[k] : (state.migrate.customMapping[k] || '');
    sel.innerHTML = `<option value="">(auto)</option>${state.migrate.detectedHeaders.map((h) => `<option value="${escapeAttr(h)}">${escapeAttr(h)}</option>`).join('')}`;
    if (prevVal && state.migrate.detectedHeaders.includes(prevVal)) {
      sel.value = prevVal;
      state.migrate.customMapping[k] = prevVal;
    }
  });
}

function collectFieldMapping() {
  if (state.migrate.source !== 'csv_json') return null;
  const out = {};
  document.querySelectorAll('#mig-mapper-box [data-map-key]').forEach((sel) => {
    const k = sel.dataset.mapKey;
    const v = String(sel.value || '').trim();
    if (v) out[k] = v;
  });
  return Object.keys(out).length ? out : null;
}

function buildMigratePayload() {
  const source = state.migrate.source;
  const rawContent = ($('mig-raw-input')?.value || '').trim();
  const siteUrl = ($('mig-site-url')?.value || '').trim();
  const maxPages = Math.max(1, Math.min(500, parseInt($('mig-max-pages')?.value || '50', 10) || 50));
  const payload = {
    source,
    options: {
      target_collection: ($('mig-collection')?.value || 'posts').trim() || 'posts',
      slug_prefix: ($('mig-prefix')?.value || '').trim(),
      status_policy: $('mig-status-policy')?.value || 'draft',
      conflict_policy: $('mig-conflict-policy')?.value || 'skip',
      generate_redirects: Boolean($('mig-gen-redirects')?.checked),
      media_policy: $('mig-download-media')?.checked ? 'download' : 'keep_external'
    }
  };
  if (source === 'wordpress_api') {
    payload.site_url = siteUrl;
    payload.max_pages = maxPages;
    payload.include_pages = Boolean($('mig-include-pages')?.checked);
  } else if (source === 'sitemap') {
    if (siteUrl) payload.site_url = siteUrl;
    if (rawContent) payload.raw_content = rawContent;
    payload.max_pages = maxPages;
    payload.path_filter = ($('mig-path-filter')?.value || '').trim();
  } else if (source === 'markdown') {
    if (state.migrate.markdownFiles.length > 0) {
      payload.markdown_files = state.migrate.markdownFiles;
    } else if (rawContent) {
      payload.raw_content = rawContent;
    }
  } else {
    if (rawContent) payload.raw_content = rawContent;
    if (source === 'csv_json') {
      payload.csv_or_json_format = $('mig-csv-format')?.value || 'auto';
      const fm = collectFieldMapping();
      if (fm) payload.field_mapping = fm;
    }
  }
  return payload;
}

function renderMigratePreviewTable() {
  const preview = state.migrate.lastPreview;
  const tbody = $('mig-preview-entries-body');
  if (!preview || !tbody) return;
  const filt = state.migrate.actionFilter || 'all';
  const rows = (preview.entries || []).filter((r) => filt === 'all' || r.action === filt);
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="zcms-muted" style="text-align:center">No entries match this filter.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map((r) => {
    const notes = (r.warnings || []).length ? escapeAttr(r.warnings.join(' • ')) : '—';
    const act = escapeAttr(r.action || 'create');
    return `<tr>
      <td><span class="zcms-mig-action-pill is-${act}">${act}</span></td>
      <td><code>${escapeAttr(r.slug)}</code></td>
      <td>${escapeAttr(r.title)}</td>
      <td>${escapeAttr(r.collection)}</td>
      <td>${escapeAttr(r.status)}</td>
      <td>${Number(r.block_count || 0)}</td>
      <td><strong>${Number(r.seo_score || 0)}</strong>/100</td>
      <td style="font-size:12px;color:var(--muted)">${notes}</td>
    </tr>`;
  }).join('');
}

async function runMigratePreview() {
  setMigrateAlert('');
  const btn = $('mig-preview-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Running Dry-Run Preview...'; }
  try {
    const payload = buildMigratePayload();
    const res = await apiJson('/api/v1/migrate/preview', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (res.status !== 'ok' || !res.preview) {
      setMigrateAlert(res.error || 'Migration preview failed. Check your input and try again.');
      showToast(res.error || 'Preview failed', 'error');
      return;
    }
    state.migrate.lastPreview = res.preview;
    state.migrate.actionFilter = 'all';
    if (res.detected_headers && res.detected_headers.length) {
      populateCsvMapper(res.detected_headers, res.effective_mapping);
    }

    const p = res.preview;
    $('mig-preview-kpis').innerHTML = [
      ['Found', p.total_found],
      ['Create / Rename', `${p.create_count} / ${p.rename_count}`],
      ['Overwrite / Skip', `${p.overwrite_count} / ${p.skip_count}`],
      ['Auto-301 Redirects', (p.redirects || []).length],
      ['Avg SEO Score', `${p.avg_seo_score}/100`]
    ].map(([k, v]) => `<div class="zcms-mig-kpi"><span>${escapeAttr(k)}</span><strong>${escapeAttr(String(v))}</strong></div>`).join('');

    const gw = $('mig-preview-warnings');
    if (gw) {
      gw.innerHTML = (p.global_warnings || [])
        .map((w) => `<div class="zcms-issue is-warn">${escapeAttr(w)}</div>`)
        .join('');
    }

    document.querySelectorAll('#mig-action-filters [data-mig-filter]').forEach((b) => {
      b.classList.toggle('is-active', b.dataset.migFilter === 'all');
    });
    renderMigratePreviewTable();

    const rBody = $('mig-preview-redirects-body');
    const rWrap = $('mig-preview-redirects-wrap');
    if (rBody && rWrap) {
      const reds = p.redirects || [];
      rWrap.classList.toggle('is-hidden', reds.length === 0);
      rBody.innerHTML = reds.map((r) => `<tr><td><code>${escapeAttr(r.from_path)}</code></td><td><code>${escapeAttr(r.to_path)}</code></td><td>${Number(r.status_code || 301)}</td></tr>`).join('');
    }

    $('mig-preview-card')?.classList.remove('is-hidden');
    $('mig-commit-card')?.classList.add('is-hidden');
    updateMigrateStep(3);
    showToast(`Preview ready: ${p.create_count} create, ${(p.redirects || []).length} redirects, avg SEO ${p.avg_seo_score}/100`, 'ok');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Run Dry-Run Preview — Zero Changes'; }
  }
}

async function runMigrateCommit() {
  setMigrateAlert('');
  const btn = $('mig-commit-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Committing Migration...'; }
  try {
    const payload = buildMigratePayload();
    const res = await apiJson('/api/v1/migrate/commit', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    if (res.status !== 'ok' || !res.report) {
      setMigrateAlert(res.error || 'Migration commit failed. Your existing site was not changed.');
      showToast(res.error || 'Commit failed', 'error');
      return;
    }
    const r = res.report;
    state.migrate.lastReport = r;
    $('mig-commit-subtitle').textContent = `Snapshot ID: ${r.snapshot_id} (saved automatically before writing).`;
    $('mig-commit-badge').textContent = 'Snapshot Saved';
    $('mig-commit-badge').className = 'zcms-badge zcms-badge-ok';
    $('mig-commit-summary').innerHTML = [
      ['Created', r.created],
      ['Overwritten / Renamed', `${r.overwritten} / ${r.renamed}`],
      ['Skipped', r.skipped],
      ['301 Redirects', r.redirects_created],
      ['Media Downloaded', r.media?.downloaded || 0]
    ].map(([k, v]) => `<div class="zcms-mig-kpi"><span>${escapeAttr(k)}</span><strong>${escapeAttr(String(v))}</strong></div>`).join('');

    const cw = $('mig-commit-warnings');
    if (cw) {
      cw.innerHTML = (r.warnings || [])
        .map((w) => `<div class="zcms-issue is-warn">${escapeAttr(w)}</div>`)
        .join('');
    }
    const rbBtn = $('mig-rollback-btn');
    if (rbBtn) { rbBtn.disabled = false; rbBtn.classList.remove('is-hidden'); rbBtn.textContent = 'Rollback This Migration'; }
    $('mig-preview-card')?.classList.add('is-hidden');
    $('mig-commit-card')?.classList.remove('is-hidden');
    updateMigrateStep(4);
    await refreshAll();
    showToast(`Migration committed (${r.created} created, ${r.redirects_created} redirects)`, 'ok');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Commit Migration (Creates Rollback Snapshot)'; }
  }
}

async function runMigrateRollback() {
  const snapId = state.migrate.lastReport?.snapshot_id;
  if (!snapId) return;
  const btn = $('mig-rollback-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Rolling Back...'; }
  try {
    const res = await apiJson('/api/v1/migrate/rollback', {
      method: 'POST',
      body: JSON.stringify({ snapshot_id: snapId })
    });
    if (res.status !== 'ok' || !res.rollback) {
      showToast(res.error || 'Rollback failed', 'error');
      if (btn) { btn.disabled = false; btn.textContent = 'Rollback This Migration'; }
      return;
    }
    const rb = res.rollback;
    $('mig-commit-badge').textContent = 'Rolled Back';
    $('mig-commit-badge').className = 'zcms-badge zcms-badge-warn';
    $('mig-commit-subtitle').textContent = `Rolled back ${rb.snapshot_id}: removed ${rb.removed_entries} page(s) and ${rb.removed_redirects} redirect(s); restored ${rb.restored_entries} pre-migration page(s).`;
    if (btn) btn.classList.add('is-hidden');
    await refreshAll();
    showToast(`Migration rolled back cleanly (${rb.removed_entries} removed)`, 'ok');
  } catch (_) {
    if (btn) { btn.disabled = false; btn.textContent = 'Rollback This Migration'; }
  }
}

function wireMigrateEvents() {
  document.querySelectorAll('[data-mig-source]').forEach((btn) => {
    btn.addEventListener('click', () => selectMigrateSource(btn.dataset.migSource));
  });
  $('mig-toggle-cli-btn')?.addEventListener('click', () => {
    $('mig-cli-box')?.classList.toggle('is-hidden');
  });
  $('mig-copy-cli-btn')?.addEventListener('click', async () => {
    const txt = $('mig-cli-snippet')?.textContent || '';
    try { await navigator.clipboard.writeText(txt); showToast('CLI command copied', 'ok'); } catch (_) {}
  });
  $('mig-file-input')?.addEventListener('change', async () => {
    const files = Array.from($('mig-file-input').files || []);
    const meta = $('mig-file-meta');
    if (!files.length) return;
    if (state.migrate.source === 'markdown') {
      const loaded = [];
      for (const f of files) {
        const text = await f.text();
        loaded.push({ relative_path: f.webkitRelativePath || f.name, content: text });
      }
      state.migrate.markdownFiles = loaded;
      if (meta) { meta.textContent = `${loaded.length} Markdown file(s) loaded`; meta.classList.remove('is-hidden'); }
    } else {
      const text = await files[0].text();
      if ($('mig-raw-input')) $('mig-raw-input').value = text;
      if (meta) { meta.textContent = `${files[0].name} (${Math.max(1, Math.round(files[0].size / 1024))} KB)`; meta.classList.remove('is-hidden'); }
      if (state.migrate.source === 'csv_json') {
        populateCsvMapper(sniffCsvHeadersClientSide(text));
      }
    }
  });
  $('mig-raw-input')?.addEventListener('input', () => {
    if (state.migrate.source === 'csv_json') {
      const headers = sniffCsvHeadersClientSide($('mig-raw-input').value);
      if (headers.length) populateCsvMapper(headers);
    }
  });
  document.querySelectorAll('#mig-action-filters [data-mig-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.migrate.actionFilter = btn.dataset.migFilter || 'all';
      document.querySelectorAll('#mig-action-filters [data-mig-filter]').forEach((b) => {
        b.classList.toggle('is-active', b === btn);
      });
      renderMigratePreviewTable();
    });
  });
  $('mig-preview-btn')?.addEventListener('click', runMigratePreview);
  $('mig-commit-btn')?.addEventListener('click', runMigrateCommit);
  $('mig-rollback-btn')?.addEventListener('click', runMigrateRollback);
  $('mig-back-btn')?.addEventListener('click', () => {
    $('mig-preview-card')?.classList.add('is-hidden');
    updateMigrateStep(2);
  });
  $('mig-reset-btn')?.addEventListener('click', () => {
    state.migrate.lastPreview = null;
    state.migrate.lastReport = null;
    state.migrate.markdownFiles = [];
    if ($('mig-raw-input')) $('mig-raw-input').value = '';
    if ($('mig-file-input')) $('mig-file-input').value = '';
    if ($('mig-site-url')) $('mig-site-url').value = '';
    if ($('mig-path-filter')) $('mig-path-filter').value = '';
    if ($('mig-prefix')) $('mig-prefix').value = '';
    if ($('mig-collection')) $('mig-collection').value = 'pages';
    if ($('mig-status-policy')) $('mig-status-policy').value = 'draft';
    if ($('mig-conflict-policy')) $('mig-conflict-policy').value = 'skip';
    $('mig-file-meta')?.classList.add('is-hidden');
    $('mig-preview-card')?.classList.add('is-hidden');
    $('mig-commit-card')?.classList.add('is-hidden');
    setMigrateAlert('');
    updateMigrateStep(1);
  });
  document.querySelectorAll('[data-mig-jump]').forEach((btn) => {
    btn.addEventListener('click', () => navigateTo(btn.dataset.migJump));
  });
  selectMigrateSource('wordpress_wxr');
}

(async function boot() {
  wireEvents();
  await tryInitWasm();
  await refreshAll();
})();
