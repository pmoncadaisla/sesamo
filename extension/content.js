// ============================================================
// Sésamo — Content Script (1Password-grade inline autofill)
//
// Zero DOM reparenting: we NEVER wrap page <input> elements in
// extra <div>s (which breaks React, Vue, flex and :first-child).
// Every injected element (inline badges, dropdowns, save banner,
// passkey modals, toast) lives inside a single CLOSED Shadow DOM
// fixed overlay positioned via getBoundingClientRect().
// ============================================================

(() => {
  if (window.__sesamoInjected) return;
  window.__sesamoInjected = true;

  const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96" fill="currentColor" width="15" height="15" aria-hidden="true"><polygon points="8,2 42,14 42,82 8,94"/><polygon points="88,2 54,14 54,82 88,94"/></svg>`;
  const CARD_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="15" height="15"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg>`;
  const SPARK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><path d="M12 3v2m0 14v2M5.6 5.6l1.5 1.5m9.8 9.8 1.5 1.5M3 12h2m14 0h2M5.6 18.4l1.5-1.5m9.8-9.8 1.5-1.5"/><circle cx="12" cy="12" r="3"/></svg>`;
  const REFRESH_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="13" height="13"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>`;
  const LOCK_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="14" height="14"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
  const PK_NS = '__mpPk';

  const STRINGS = {
    es: {
      'dd.locked': 'Sésamo está bloqueado',
      'dd.lockedSub': 'Abre la extensión para desbloquear tu bóveda',
      'dd.unlock': 'Desbloquear Sésamo',
      'dd.empty': 'Sin contraseñas guardadas para este sitio',
      'dd.emptyCards': 'Sin tarjetas guardadas',
      'dd.emptyOtp': 'Sin códigos 2FA para este sitio',
      'dd.generate': 'Usar contraseña sugerida',
      'dd.generateNew': 'Generar contraseña segura',
      'dd.open': 'Abrir Sésamo',
      'dd.fillOtp': 'Rellenar código 2FA',
      'gen.filled': 'Contraseña segura rellenada',
      'fill.done': 'Credenciales rellenadas',
      'fill.totp': 'Rellenado · código 2FA copiado',
      'fill.card': 'Tarjeta rellenada',
      'save.title.new': '¿Guardar en Sésamo?',
      'save.title.update': '¿Actualizar contraseña?',
      'save.userPh': 'Usuario o email',
      'save.noUser': 'Sin usuario',
      'save.save': 'Guardar',
      'save.update': 'Actualizar',
      'save.dismiss': 'Ahora no',
      'save.never': 'Nunca aquí',
      'save.saved': 'Guardado en Sésamo',
      'save.updated': 'Contraseña actualizada',
      'save.failed': 'Error al guardar: {err}',
      'pk.shared': 'compartida',
      'pk.createTitle': 'Crear passkey',
      'pk.createFor': 'Para {rp}',
      'pk.saveTo': 'Guardar en',
      'pk.cancel': 'Cancelar',
      'pk.create': 'Crear',
      'pk.useTitle': 'Usar passkey',
      'pk.useFor': 'Para {rp}',
      'pk.lockedTitle': 'Sésamo está bloqueado',
      'pk.lockedBody': 'Desbloquea la extensión para usar tus passkeys, o continúa con el navegador.',
      'pk.useBrowser': 'Usar el navegador',
      'untitled': 'Sin título',
    },
    en: {
      'dd.locked': 'Sésamo is locked',
      'dd.lockedSub': 'Open the extension to unlock your vault',
      'dd.unlock': 'Unlock Sésamo',
      'dd.empty': 'No saved logins for this site',
      'dd.emptyCards': 'No saved cards',
      'dd.emptyOtp': 'No 2FA codes for this site',
      'dd.generate': 'Use suggested password',
      'dd.generateNew': 'Generate strong password',
      'dd.open': 'Open Sésamo',
      'dd.fillOtp': 'Fill 2FA code',
      'gen.filled': 'Strong password filled',
      'fill.done': 'Credentials filled',
      'fill.totp': 'Filled · 2FA code copied',
      'fill.card': 'Card filled',
      'save.title.new': 'Save to Sésamo?',
      'save.title.update': 'Update password?',
      'save.userPh': 'Username or email',
      'save.noUser': 'No username',
      'save.save': 'Save',
      'save.update': 'Update',
      'save.dismiss': 'Not now',
      'save.never': 'Never for this site',
      'save.saved': 'Saved to Sésamo',
      'save.updated': 'Password updated',
      'save.failed': 'Could not save: {err}',
      'pk.shared': 'shared',
      'pk.createTitle': 'Create passkey',
      'pk.createFor': 'For {rp}',
      'pk.saveTo': 'Save to',
      'pk.cancel': 'Cancel',
      'pk.create': 'Create',
      'pk.useTitle': 'Use passkey',
      'pk.useFor': 'For {rp}',
      'pk.lockedTitle': 'Sésamo is locked',
      'pk.lockedBody': 'Unlock the extension to use your passkeys, or continue with the browser.',
      'pk.useBrowser': 'Use browser',
      'untitled': 'Untitled',
    },
  };
  const LOCALE = (navigator.language || 'es').toLowerCase().startsWith('en') ? 'en' : 'es';
  const t = (k, vars) => {
    let s = STRINGS[LOCALE]?.[k] || STRINGS.es[k] || k;
    if (vars) for (const [vk, vv] of Object.entries(vars)) s = s.replace('{' + vk + '}', vv);
    return s;
  };
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function bg(msg) {
    return new Promise(resolve => {
      try {
        chrome.runtime.sendMessage(msg, resp => {
          void chrome.runtime.lastError;
          resolve(resp);
        });
      } catch { resolve(undefined); }
    });
  }

  // --- Closed Shadow DOM overlay host ---
  let hostEl = null;
  let shadow = null;
  let rootEl = null;
  let badgeLayer = null;
  let dropdownEl = null;
  let saveBannerEl = null;
  let pkOverlayEl = null;
  let pkDropdownEl = null;
  let toastLayer = null;

  const SHADOW_CSS = `
    :host { all: initial !important; }
    .sm-root {
      --bg: #ffffff;
      --surface: #ffffff;
      --surface2: #f4f4f5;
      --hover: #f0f1f3;
      --border: #e4e4e7;
      --text: #111827;
      --text2: #4b5563;
      --text3: #6b7280;
      --accent: #f16e00;
      --accent-hover: #d55e00;
      --on-accent: #000000;
      --accent-tint: rgba(241, 110, 0, 0.10);
      --danger: #cd3c14;
      --shadow: 0 12px 34px -6px rgba(0, 0, 0, 0.22), 0 0 0 1px rgba(0, 0, 0, 0.06);
      --radius: 8px;
      --font: -apple-system, BlinkMacSystemFont, 'Helvetica Neue', 'Segoe UI', Inter, Roboto, Arial, sans-serif;
      --mono: ui-monospace, 'SF Mono', Menlo, Consolas, monospace;
      position: fixed;
      inset: 0;
      pointer-events: none;
      z-index: 2147483647;
      font-family: var(--font);
      font-size: 13px;
      line-height: 1.4;
      color: var(--text);
      -webkit-font-smoothing: antialiased;
    }
    .sm-root.light-skin {
      --accent: #0d9373;
      --accent-hover: #0b7f64;
      --on-accent: #ffffff;
      --accent-tint: rgba(13, 147, 115, 0.10);
    }
    @media (prefers-color-scheme: dark) {
      .sm-root {
        --bg: #18181b;
        --surface: #1f1f23;
        --surface2: #27272a;
        --hover: #2e2e33;
        --border: #3f3f46;
        --text: #fafafa;
        --text2: #d4d4d8;
        --text3: #a1a1aa;
        --accent: #ff7900;
        --accent-hover: #f16e00;
        --on-accent: #000000;
        --accent-tint: rgba(255, 121, 0, 0.16);
        --shadow: 0 16px 40px -6px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(255, 255, 255, 0.08);
      }
      .sm-root.light-skin {
        --accent: #16b590;
        --accent-hover: #2ecfa9;
        --on-accent: #06251c;
        --accent-tint: rgba(22, 181, 144, 0.16);
      }
    }
    * { box-sizing: border-box; font-family: inherit; }

    /* Inline field icon */
    .sm-badge {
      position: fixed;
      pointer-events: auto;
      width: 24px;
      height: 24px;
      border: none;
      border-radius: 5px;
      background: transparent;
      color: var(--text3);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      padding: 0;
      opacity: 0.72;
      transition: opacity 120ms ease, color 120ms ease, background 120ms ease, transform 120ms ease;
    }
    .sm-badge:hover, .sm-badge.active {
      opacity: 1;
      color: var(--accent);
      background: var(--accent-tint);
    }
    .sm-badge.has-match { opacity: 0.96; color: var(--accent); }

    /* Inline dropdown */
    .sm-dd {
      position: fixed;
      pointer-events: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      overflow: hidden;
      min-width: 276px;
      max-width: 380px;
      animation: sm-pop 120ms cubic-bezier(.16,1,.3,1);
    }
    @keyframes sm-pop { from { opacity: 0; transform: translateY(-4px) scale(.99); } to { opacity: 1; transform: none; } }
    .sm-dd-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 12px;
      background: var(--surface2);
      border-bottom: 1px solid var(--border);
      font-size: 11px;
      font-weight: 600;
      color: var(--text2);
    }
    .sm-dd-brand { display: flex; align-items: center; gap: 6px; color: var(--text); }
    .sm-dd-brand svg { color: var(--accent); width: 13px; height: 13px; }
    .sm-dd-list { max-height: 240px; overflow-y: auto; padding: 4px; }
    .sm-dd-row {
      display: flex;
      align-items: center;
      gap: 10px;
      width: 100%;
      padding: 8px 10px;
      border: none;
      border-radius: 6px;
      background: transparent;
      color: var(--text);
      cursor: pointer;
      text-align: left;
      transition: background 90ms ease;
    }
    .sm-dd-row:hover, .sm-dd-row.sel { background: var(--hover); }
    .sm-dd-avatar {
      width: 30px;
      height: 30px;
      border-radius: 6px;
      background: var(--accent-tint);
      color: var(--accent);
      font-weight: 700;
      font-size: 13px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .sm-dd-info { min-width: 0; flex: 1; }
    .sm-dd-title {
      font-weight: 600;
      font-size: 13px;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .sm-dd-sub {
      font-size: 11.5px;
      color: var(--text3);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .sm-pill {
      font-size: 9.5px;
      font-weight: 700;
      padding: 1px 5px;
      border-radius: 4px;
      background: var(--accent-tint);
      color: var(--accent);
      flex-shrink: 0;
      letter-spacing: .02em;
    }
    .sm-dd-sep { height: 1px; background: var(--border); margin: 4px 0; }
    .sm-dd-empty { padding: 14px 12px; text-align: center; color: var(--text3); font-size: 12.5px; }
    .sm-dd-empty strong { display: block; color: var(--text); margin-bottom: 2px; font-size: 13px; }
    .sm-dd-gen {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 8px 10px;
      border-radius: 6px;
      cursor: pointer;
    }
    .sm-dd-gen:hover, .sm-dd-gen.sel { background: var(--hover); }
    .sm-dd-gen-pw {
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--text2);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }
    .sm-icon-btn {
      width: 26px;
      height: 26px;
      border: 1px solid var(--border);
      border-radius: 5px;
      background: var(--surface);
      color: var(--text2);
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      flex-shrink: 0;
    }
    .sm-icon-btn:hover { color: var(--text); border-color: var(--text3); }
    .sm-dd-foot {
      display: flex;
      gap: 4px;
      padding: 6px 8px;
      border-top: 1px solid var(--border);
      background: var(--surface2);
    }
    .sm-dd-act {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 6px 10px;
      border: none;
      border-radius: 5px;
      background: transparent;
      color: var(--text);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .sm-dd-act:hover { background: var(--hover); }
    .sm-dd-act.primary { background: var(--accent); color: var(--on-accent); }
    .sm-dd-act.primary:hover { background: var(--accent-hover); }

    /* Save banner (top-right) */
    .sm-save {
      position: fixed;
      top: 16px;
      right: 16px;
      width: 336px;
      pointer-events: auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      padding: 14px;
      animation: sm-pop 160ms cubic-bezier(.16,1,.3,1);
    }
    .sm-save-head { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
    .sm-save-icon {
      width: 32px; height: 32px; border-radius: 6px;
      background: var(--accent); color: var(--on-accent);
      display: flex; align-items: center; justify-content: center; flex-shrink: 0;
    }
    .sm-save-title { font-weight: 700; font-size: 14px; color: var(--text); }
    .sm-save-site { font-size: 12px; color: var(--text3); }
    .sm-save-field {
      width: 100%;
      padding: 7px 10px;
      border: 1px solid var(--border);
      border-radius: 5px;
      background: var(--bg);
      color: var(--text);
      font-size: 12.5px;
      margin-bottom: 8px;
      outline: none;
    }
    .sm-save-field:focus { border-color: var(--accent); }
    .sm-save-actions { display: flex; gap: 6px; margin-top: 6px; }
    .sm-btn {
      padding: 7px 12px;
      border-radius: 5px;
      border: 1px solid var(--border);
      background: var(--surface2);
      color: var(--text);
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .sm-btn:hover { background: var(--hover); }
    .sm-btn.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); flex: 1; font-weight: 700; }
    .sm-btn.primary:hover { background: var(--accent-hover); }
    .sm-btn.ghost { border-color: transparent; background: transparent; color: var(--text3); }
    .sm-btn.ghost:hover { color: var(--text); background: var(--hover); }

    /* Passkey modal */
    .sm-modal-bg {
      position: fixed; inset: 0; pointer-events: auto;
      background: rgba(0, 0, 0, 0.48);
      display: flex; align-items: center; justify-content: center;
      padding: 16px;
    }
    .sm-modal {
      width: 100%; max-width: 360px;
      background: var(--surface); border: 1px solid var(--border);
      border-radius: var(--radius); box-shadow: var(--shadow);
      padding: 18px;
    }
    .sm-modal-brand { display: flex; align-items: center; gap: 7px; font-weight: 700; font-size: 13px; margin-bottom: 10px; }
    .sm-modal-brand svg { color: var(--accent); }
    .sm-modal-title { font-size: 16px; font-weight: 700; margin-bottom: 4px; }
    .sm-modal-sub { font-size: 12.5px; color: var(--text3); margin-bottom: 12px; }
    .sm-modal-label { display: block; font-size: 11.5px; font-weight: 600; color: var(--text2); margin-bottom: 4px; }
    .sm-modal-list { max-height: 220px; overflow-y: auto; margin-bottom: 12px; }
    .sm-modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 12px; }

    /* Toast */
    .sm-toasts {
      position: fixed;
      bottom: 18px;
      right: 18px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      pointer-events: none;
    }
    .sm-toast {
      background: #111111;
      color: #ffffff;
      border-radius: 6px;
      padding: 9px 14px;
      font-size: 12.5px;
      font-weight: 500;
      box-shadow: var(--shadow);
      display: flex;
      align-items: center;
      gap: 8px;
      animation: sm-pop 140ms ease;
    }
    .sm-toast.err { background: var(--danger); }
    .sm-toast svg { color: var(--accent); width: 13px; height: 13px; }
    .sm-toast.err svg { color: #fff; }
  `;

  let uiTheme = 'orange';
  let inlineEnabled = true;
  let clipboardClearSeconds = 30;
  let cachedLoggedIn = false;
  let cachedMatchCount = 0;

  function ensureShadow() {
    if (shadow) return shadow;
    hostEl = document.createElement('div');
    hostEl.setAttribute('data-sesamo-host', '');
    hostEl.style.cssText = 'position:fixed!important;inset:0!important;width:0!important;height:0!important;pointer-events:none!important;z-index:2147483647!important;';
    (document.documentElement || document.body).appendChild(hostEl);
    shadow = hostEl.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = SHADOW_CSS;
    shadow.appendChild(style);
    rootEl = document.createElement('div');
    rootEl.className = 'sm-root' + (uiTheme === 'light' ? ' light-skin' : '');
    badgeLayer = document.createElement('div');
    toastLayer = document.createElement('div');
    toastLayer.className = 'sm-toasts';
    rootEl.appendChild(badgeLayer);
    rootEl.appendChild(toastLayer);
    shadow.appendChild(rootEl);
    return shadow;
  }

  function applyTheme(theme) {
    uiTheme = theme || 'orange';
    if (rootEl) rootEl.classList.toggle('light-skin', uiTheme === 'light');
  }

  // --- Field classification (strict, low false positives) ---
  function isVisible(el) {
    if (!el || !el.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 40 || r.height < 18) return false;
    const cs = getComputedStyle(el);
    return cs.display !== 'none' && cs.visibility !== 'hidden' && parseFloat(cs.opacity) > 0.05;
  }

  function attrsOf(el) {
    return [
      el.type, el.name, el.id, el.autocomplete, el.getAttribute('autocomplete'),
      el.placeholder, el.getAttribute('aria-label'), el.getAttribute('data-testid'),
    ].filter(Boolean).join(' ').toLowerCase();
  }

  function classifyField(el) {
    if (!el || el.tagName !== 'INPUT') return null;
    const type = (el.type || 'text').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'checkbox', 'radio', 'file', 'image', 'range', 'color', 'date', 'search'].includes(type)) return null;
    const ac = (el.getAttribute('autocomplete') || el.autocomplete || '').toLowerCase();
    const attrs = attrsOf(el);

    if (ac.includes('one-time-code') || /\b(otp|totp|2fa|mfa|verification.?code|auth.?code|c[oó]digo)\b/i.test(attrs)) {
      if ((el.maxLength > 0 && el.maxLength <= 8) || ac.includes('one-time-code') || /\b(otp|totp|2fa|mfa)\b/i.test(attrs)) {
        return 'otp';
      }
    }
    if (ac.includes('cc-number') || ac.includes('cc-csc') || ac.includes('cc-exp') || ac.includes('cc-name')) {
      return 'card';
    }
    if (/\b(card.?number|cc.?num|credit.?card|numero.?tarjeta|cvv|cvc)\b/i.test(attrs)) {
      return 'card';
    }
    if (type === 'password') {
      return ac.includes('new-password') ? 'new-password' : 'password';
    }
    if (type !== 'text' && type !== 'email' && type !== 'tel') return null;
    if (/\b(search|buscar|filter|filtro|query|coupon|promo|zip|postal|captcha|newsletter|subscribe|suscrib)\b/i.test(attrs)) return null;

    if (ac.includes('username') || ac.includes('email')) return 'username';
    if (/\b(user(name)?|e-?mail|login|signin|account|identifier|usuario|correo)\b/i.test(attrs)) return 'username';
    if (type === 'email') {
      // Avoid standalone newsletter email inputs when no password or login cue exists.
      const form = el.closest('form');
      if (form && form.querySelector('input[type="password"]')) return 'username';
      if (/\b(log ?in|sign ?in|sign ?up|entrar|acceder|cuenta|auth)\b/i.test((form?.textContent || '').slice(0, 400))) return 'username';
      if (/\b(login|signin|auth|account|session|sso)\b/i.test(location.pathname + ' ' + document.title)) return 'username';
    }
    return null;
  }

  function allInputs(root = document, out = []) {
    if (!root) return out;
    const list = root.querySelectorAll ? root.querySelectorAll('input') : [];
    for (const el of list) out.push(el);
    const hosts = root.querySelectorAll ? root.querySelectorAll('*') : [];
    for (const h of hosts) {
      if (h.shadowRoot) allInputs(h.shadowRoot, out);
    }
    return out;
  }

  function findPartnerFields(field) {
    const scope = field.closest('form') || document;
    const inputs = allInputs(scope).filter(isVisible);
    const kind = classifyField(field);
    let pw = (kind === 'password' || kind === 'new-password') ? field : null;
    let user = kind === 'username' ? field : null;
    if (!pw) pw = inputs.find(i => i.type === 'password') || null;
    if (!user) {
      const idx = pw ? inputs.indexOf(pw) : inputs.length;
      for (let i = idx - 1; i >= 0; i--) {
        if (classifyField(inputs[i]) === 'username') { user = inputs[i]; break; }
      }
      if (!user) {
        for (let i = idx + 1; i < inputs.length; i++) {
          if (classifyField(inputs[i]) === 'username') { user = inputs[i]; break; }
        }
      }
    }
    return { user, pw };
  }

  // --- Tracked badges (Map<HTMLInputElement, { btn, kind }>) ---
  const tracked = new Map();
  let activeField = null;
  let ddItems = []; // selectable rows for keyboard nav
  let ddSelected = -1;
  let rafId = null;
  let lastTypedUsername = '';

  function scanFields() {
    if (!inlineEnabled) { clearAllBadges(); return; }
    ensureShadow();
    const seen = new Set();
    for (const el of allInputs(document)) {
      const kind = classifyField(el);
      if (!kind || !isVisible(el)) continue;
      if (el.getBoundingClientRect().width < 110) continue;
      seen.add(el);
      if (!tracked.has(el)) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'sm-badge';
        btn.tabIndex = -1;
        btn.title = 'Sésamo';
        btn.innerHTML = kind === 'card' ? CARD_SVG : LOGO_SVG;
        btn.addEventListener('mousedown', e => {
          e.preventDefault();
          e.stopPropagation();
          if (dropdownEl && activeField === el) closeDropdown();
          else openDropdown(el);
        });
        badgeLayer.appendChild(btn);
        tracked.set(el, { btn, kind });
      } else {
        const entry = tracked.get(el);
        if (entry.kind !== kind) {
          entry.kind = kind;
          entry.btn.innerHTML = kind === 'card' ? CARD_SVG : LOGO_SVG;
        }
      }
    }
    for (const [el, entry] of tracked.entries()) {
      if (!seen.has(el)) {
        entry.btn.remove();
        tracked.delete(el);
        if (activeField === el) closeDropdown();
      }
    }
    positionBadges();
  }

  function clearAllBadges() {
    for (const entry of tracked.values()) entry.btn.remove();
    tracked.clear();
  }

  function positionBadges() {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    for (const [el, entry] of tracked.entries()) {
      const r = el.getBoundingClientRect();
      if (r.width < 110 || r.height < 18 || r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) {
        entry.btn.style.display = 'none';
        continue;
      }
      entry.btn.style.display = 'flex';
      // Leave space if the input already has a native/page eye icon on the right.
      const offset = (entry.kind === 'password' || entry.kind === 'new-password') && r.width > 180 ? 34 : 30;
      entry.btn.style.left = Math.max(r.left + 4, r.right - offset) + 'px';
      entry.btn.style.top = (r.top + (r.height - 24) / 2) + 'px';
      entry.btn.classList.toggle('active', activeField === el && !!dropdownEl);
      entry.btn.classList.toggle('has-match', cachedLoggedIn && cachedMatchCount > 0 && entry.kind !== 'card');
    }
    if (dropdownEl && activeField) positionDropdown(activeField);
  }

  function schedulePosition() {
    if (rafId) return;
    rafId = requestAnimationFrame(() => {
      rafId = null;
      positionBadges();
    });
  }

  function positionDropdown(field) {
    if (!dropdownEl) return;
    const r = field.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const width = Math.min(Math.max(r.width, 288), 380);
    dropdownEl.style.width = width + 'px';
    const left = Math.max(8, Math.min(r.left, vw - width - 8));
    dropdownEl.style.left = left + 'px';
    const estH = dropdownEl.offsetHeight || 220;
    const spaceBelow = vh - r.bottom - 8;
    const spaceAbove = r.top - 8;
    if (spaceBelow >= estH || spaceBelow >= spaceAbove) {
      dropdownEl.style.top = (r.bottom + 5) + 'px';
    } else {
      dropdownEl.style.top = Math.max(8, r.top - estH - 5) + 'px';
    }
  }

  // --- Inline dropdown ---
  let ddReqSeq = 0;

  async function openDropdown(field, { fromFocus = false } = {}) {
    const seq = ++ddReqSeq;
    const kind = classifyField(field);
    if (!kind) return;
    ensureShadow();

    const resp = await bg({ type: 'getMatchingItems', includeCards: kind === 'card' });
    if (seq !== ddReqSeq) return; // superseded
    const locked = !!resp?.locked;
    cachedLoggedIn = !locked;
    const items = resp?.items || [];
    const cards = resp?.cards || [];
    cachedMatchCount = items.length;

    // On passive focus, don't pop an empty box — only pop if we have matches,
    // a new-password field (for generator), or cards on a card field.
    if (fromFocus) {
      const relevant =
        (kind === 'card' && cards.length > 0) ||
        (kind === 'otp' && items.some(i => i.hasTotp)) ||
        (kind === 'new-password' && !locked) ||
        ((kind === 'username' || kind === 'password') && (items.length > 0));
      if (!relevant) { positionBadges(); return; }
    }

    let suggestedPw = '';
    if (!locked && (kind === 'new-password' || (kind === 'password' && items.length === 0))) {
      const g = await bg({ type: 'generatePassword', length: 20 });
      suggestedPw = g?.password || '';
    }

    closeDropdown();
    activeField = field;
    dropdownEl = document.createElement('div');
    dropdownEl.className = 'sm-dd';
    dropdownEl.setAttribute('role', 'listbox');
    ddItems = [];
    ddSelected = -1;

    const host = location.hostname.replace(/^www\./, '');
    dropdownEl.innerHTML = `
      <div class="sm-dd-head">
        <div class="sm-dd-brand">${LOGO_SVG}<span>Sésamo</span></div>
        <span>${esc(host)}</span>
      </div>
      <div class="sm-dd-list"></div>
      <div class="sm-dd-foot"></div>
    `;
    const list = dropdownEl.querySelector('.sm-dd-list');
    const foot = dropdownEl.querySelector('.sm-dd-foot');

    const addRow = (el, onSelect) => {
      const idx = ddItems.length;
      ddItems.push({ el, onSelect });
      el.addEventListener('mouseenter', () => setSelected(idx));
      el.addEventListener('mousedown', e => {
        if (e.target.closest('.sm-icon-btn')) return;
        e.preventDefault();
        e.stopPropagation();
        onSelect();
      });
      list.appendChild(el);
    };

    if (locked) {
      list.innerHTML = `<div class="sm-dd-empty"><strong>${esc(t('dd.locked'))}</strong>${esc(t('dd.lockedSub'))}</div>`;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sm-dd-act primary';
      btn.innerHTML = `${LOCK_SVG}<span>${esc(t('dd.unlock'))}</span>`;
      btn.addEventListener('mousedown', e => { e.preventDefault(); closeDropdown(); bg({ type: 'openPopup' }); });
      foot.appendChild(btn);
    } else if (kind === 'card') {
      if (!cards.length) {
        list.innerHTML = `<div class="sm-dd-empty">${esc(t('dd.emptyCards'))}</div>`;
      } else {
        for (const c of cards) {
          const row = document.createElement('button');
          row.type = 'button';
          row.className = 'sm-dd-row';
          const sub = [c.last4 ? `•••• ${c.last4}` : '', c.exp, c.accountEmail || c.cardHolder].filter(Boolean).join(' · ');
          row.innerHTML = `
            <div class="sm-dd-avatar">${CARD_SVG}</div>
            <div class="sm-dd-info">
              <div class="sm-dd-title">${esc(c.title)}</div>
              <div class="sm-dd-sub">${esc(sub)}</div>
            </div>
          `;
          addRow(row, () => fillCardById(c.itemId, c.accountId, field));
        }
      }
      addOpenFooter(foot);
    } else if (kind === 'otp') {
      const totpItems = items.filter(i => i.hasTotp);
      if (!totpItems.length) {
        list.innerHTML = `<div class="sm-dd-empty">${esc(t('dd.emptyOtp'))}</div>`;
      } else {
        for (const it of totpItems) {
          const row = document.createElement('button');
          row.type = 'button';
          row.className = 'sm-dd-row';
          row.innerHTML = `
            <div class="sm-dd-avatar">${esc(it.icon || (it.title || '?')[0].toUpperCase())}</div>
            <div class="sm-dd-info">
              <div class="sm-dd-title">${esc(it.title || t('untitled'))} <span class="sm-pill">2FA</span></div>
              <div class="sm-dd-sub">${esc(it.username || t('dd.fillOtp'))}</div>
            </div>
          `;
          addRow(row, () => fillOtpById(it.itemId, it.accountId, field));
        }
      }
      addOpenFooter(foot);
    } else {
      if (items.length) {
        for (const it of items) {
          const row = document.createElement('button');
          row.type = 'button';
          row.className = 'sm-dd-row';
          row.innerHTML = `
            <div class="sm-dd-avatar">${esc(it.icon || (it.title || '?')[0].toUpperCase())}</div>
            <div class="sm-dd-info">
              <div class="sm-dd-title">
                <span>${esc(it.title || t('untitled'))}</span>
                ${it.hasTotp ? '<span class="sm-pill">2FA</span>' : ''}
              </div>
              <div class="sm-dd-sub">${esc([it.username || it.vaultName || '', it.accountEmail || ''].filter(Boolean).join(' · '))}</div>
            </div>
          `;
          addRow(row, () => fillLoginById(it.itemId, it.accountId, field));
        }
      } else if (!suggestedPw) {
        list.innerHTML = `<div class="sm-dd-empty">${esc(t('dd.empty'))}</div>`;
      }

      if (suggestedPw) {
        if (items.length) {
          const sep = document.createElement('div');
          sep.className = 'sm-dd-sep';
          list.appendChild(sep);
        }
        const gen = document.createElement('div');
        gen.className = 'sm-dd-gen';
        gen.innerHTML = `
          <div class="sm-dd-avatar">${SPARK_SVG}</div>
          <div class="sm-dd-info">
            <div class="sm-dd-title">${esc(t('dd.generate'))}</div>
            <div class="sm-dd-gen-pw">${esc(suggestedPw)}</div>
          </div>
          <button type="button" class="sm-icon-btn" title="Regenerar">${REFRESH_SVG}</button>
        `;
        const pwEl = gen.querySelector('.sm-dd-gen-pw');
        gen.querySelector('.sm-icon-btn').addEventListener('mousedown', async e => {
          e.preventDefault();
          e.stopPropagation();
          const g = await bg({ type: 'generatePassword', length: 20 });
          if (g?.password) { suggestedPw = g.password; pwEl.textContent = suggestedPw; }
        });
        addRow(gen, () => {
          applyGeneratedPassword(field, suggestedPw);
          closeDropdown();
        });
      }

      if (kind !== 'username' && !suggestedPw) {
        const gBtn = document.createElement('button');
        gBtn.type = 'button';
        gBtn.className = 'sm-dd-act';
        gBtn.innerHTML = `${SPARK_SVG}<span>${esc(t('dd.generateNew'))}</span>`;
        gBtn.addEventListener('mousedown', async e => {
          e.preventDefault();
          const g = await bg({ type: 'generatePassword', length: 20 });
          if (g?.password) applyGeneratedPassword(field, g.password);
          closeDropdown();
        });
        foot.appendChild(gBtn);
      }
      addOpenFooter(foot);
    }

    rootEl.appendChild(dropdownEl);
    positionDropdown(field);
    positionBadges();
    if (ddItems.length === 1 && !fromFocus) setSelected(0);
  }

  function addOpenFooter(foot) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sm-dd-act';
    btn.textContent = t('dd.open');
    btn.addEventListener('mousedown', e => { e.preventDefault(); closeDropdown(); bg({ type: 'openPopup' }); });
    foot.appendChild(btn);
  }

  function setSelected(idx) {
    ddSelected = idx;
    ddItems.forEach((d, i) => d.el.classList.toggle('sel', i === idx));
    if (idx >= 0 && ddItems[idx]) ddItems[idx].el.scrollIntoView({ block: 'nearest' });
  }

  function closeDropdown() {
    if (dropdownEl) { dropdownEl.remove(); dropdownEl = null; }
    activeField = null;
    ddItems = [];
    ddSelected = -1;
    positionBadges();
  }

  // --- Filling helpers ---
  function setInputValue(el, value) {
    if (!el || value == null) return;
    const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    el.focus({ preventScroll: true });
    if (setter) setter.call(el, String(value));
    else el.value = String(value);
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
  }

  function copyWithAutoClear(text) {
    if (!text) return;
    navigator.clipboard?.writeText(text).then(() => {
      if (clipboardClearSeconds > 0) {
        setTimeout(() => {
          navigator.clipboard?.readText?.().then(cur => {
            if (cur === text) navigator.clipboard.writeText('').catch(() => {});
          }).catch(() => {});
        }, clipboardClearSeconds * 1000);
      }
    }).catch(() => {});
  }

  async function fillLoginById(itemId, accountId, anchorField) {
    const secret = await bg({ type: 'getItemSecret', itemId, accountId });
    if (!secret || secret.error) { showToast(secret?.error || 'Error', true); return; }
    applyLogin(secret, anchorField);
    closeDropdown();
  }

  function applyLogin(secret, anchorField) {
    const scope = anchorField ? (anchorField.closest('form') || document) : document;
    const inputs = allInputs(scope).filter(isVisible);
    let userField = null;
    let pwField = null;
    let otpField = null;

    if (anchorField) {
      const pair = findPartnerFields(anchorField);
      userField = pair.user;
      pwField = pair.pw;
    } else {
      pwField = inputs.find(i => i.type === 'password') || null;
      userField = inputs.find(i => classifyField(i) === 'username') || null;
    }
    otpField = inputs.find(i => classifyField(i) === 'otp') || null;

    let filled = false;
    if (userField && secret.username) { setInputValue(userField, secret.username); lastTypedUsername = secret.username; filled = true; }
    if (pwField && secret.password) { setInputValue(pwField, secret.password); filled = true; }
    if (otpField && secret.totp) { setInputValue(otpField, secret.totp); filled = true; }
    else if (secret.totp && filled) {
      copyWithAutoClear(secret.totp);
      showToast(t('fill.totp'));
      return;
    }
    if (filled) showToast(t('fill.done'));
  }

  async function fillOtpById(itemId, accountId, otpField) {
    const secret = await bg({ type: 'getItemSecret', itemId, accountId, wantTotp: true });
    if (secret?.totp) {
      setInputValue(otpField, secret.totp);
      showToast(t('fill.done'));
    }
    closeDropdown();
  }

  async function fillCardById(itemId, accountId, anchorField) {
    const card = await bg({ type: 'getCardSecret', itemId, accountId });
    if (!card || card.error) return;
    applyCard(card, anchorField);
    closeDropdown();
  }

  function applyCard(card, anchorField) {
    const scope = (anchorField && anchorField.closest('form')) || document;
    const fields = [...scope.querySelectorAll('input, select')].filter(isVisible);
    const expMatch = (card.card_exp || '').match(/^(\d{1,2})\s*[/\-]\s*(\d{2,4})$/);
    const expMonth = expMatch ? expMatch[1].padStart(2, '0') : '';
    const expYearRaw = expMatch ? expMatch[2] : '';
    const expYear2 = expYearRaw.length === 4 ? expYearRaw.slice(2) : expYearRaw;
    const expYear4 = expYearRaw.length === 2 ? '20' + expYearRaw : expYearRaw;

    let filled = false;
    for (const el of fields) {
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      const a = attrsOf(el);
      if (ac.includes('cc-name') || /\b(card.?holder|name.?on.?card|titular)\b/i.test(a)) {
        if (card.card_holder) { setInputValue(el, card.card_holder); filled = true; }
      } else if (ac.includes('cc-number') || /\b(card.?num|cc.?num|credit.?card|tarjeta)\b/i.test(a)) {
        if (card.card_number) { setInputValue(el, card.card_number.replace(/\s+/g, ' ').trim()); filled = true; }
      } else if (ac.includes('cc-exp-month') || /\b(exp.?month|cc.?month|mes)\b/i.test(a)) {
        if (expMonth) { setSelectOrInput(el, [expMonth, String(parseInt(expMonth, 10))]); filled = true; }
      } else if (ac.includes('cc-exp-year') || /\b(exp.?year|cc.?year|a[nñ]o)\b/i.test(a)) {
        if (expYear4) { setSelectOrInput(el, [expYear4, expYear2]); filled = true; }
      } else if (ac.includes('cc-exp') || /\b(expir|caduc|mm\s*\/\s*yy|mm\s*\/\s*aa)\b/i.test(a)) {
        if (expMonth && expYear2) { setInputValue(el, `${expMonth}/${expYear2}`); filled = true; }
      } else if (ac.includes('cc-csc') || /\b(cvv|cvc|csc|security.?code)\b/i.test(a)) {
        if (card.card_cvv) { setInputValue(el, card.card_cvv); filled = true; }
      }
    }
    if (filled) showToast(t('fill.card'));
  }

  function setSelectOrInput(el, candidates) {
    if (el.tagName === 'SELECT') {
      const opt = [...el.options].find(o => candidates.includes(o.value.trim()) || candidates.includes(o.text.trim()));
      if (opt) setInputValue(el, opt.value);
    } else {
      setInputValue(el, candidates[0]);
    }
  }

  function applyGeneratedPassword(field, password) {
    const scope = field.closest('form') || document;
    const pws = allInputs(scope).filter(i => i.type === 'password' && isVisible(i));
    if (pws.length) {
      for (const f of pws) setInputValue(f, password);
    } else {
      setInputValue(field, password);
    }
    const { user } = findPartnerFields(field);
    stageCredentials((user && user.value) || lastTypedUsername, password);
    copyWithAutoClear(password);
    showToast(t('gen.filled'));
  }

  // --- Credential capture -> pending save ---
  function stageCredentials(username, password) {
    if (!password) return;
    bg({
      type: 'stagePendingSave',
      username: username || '',
      password,
      site: extractSiteName(),
    });
  }

  function bestPasswordField(scope) {
    let fields = allInputs(scope || document).filter(f => f.type === 'password' && f.value);
    if (!fields.length) return null;
    const vis = fields.filter(isVisible);
    if (vis.length) fields = vis;
    const news = fields.filter(f => (f.getAttribute('autocomplete') || '').toLowerCase().includes('new-password'));
    const pool = news.length ? news : fields;
    return pool[pool.length - 1];
  }

  function captureAndStage(scope) {
    const pw = bestPasswordField(scope) || bestPasswordField(document);
    if (!pw) return;
    const { user } = findPartnerFields(pw);
    stageCredentials((user && user.value) || lastTypedUsername, pw.value);
  }

  let bannerTimer = null;
  function scheduleSameDocumentBanner() {
    clearTimeout(bannerTimer);
    bannerTimer = setTimeout(offerPendingSave, 1400);
  }

  async function offerPendingSave() {
    if (saveBannerEl) return;
    const resp = await bg({ type: 'checkPendingSave' });
    if (resp?.pending) showSaveBanner(resp.pending);
  }

  function looksLikeSubmit(btn, form) {
    const type = (btn.type || '').toLowerCase();
    if (type === 'submit') return true;
    if (btn.tagName === 'BUTTON' && form && type !== 'button' && type !== 'reset') return true;
    return /\b(log ?in|sign ?in|sign ?up|submit|continue|next|entrar|iniciar|acceder|registr|continuar|siguiente|enviar|guardar|crear)\b/i
      .test(btn.textContent || btn.value || '');
  }

  async function showSaveBanner(pending) {
    removeSaveBanner();
    ensureShadow();
    const isUpdate = pending.kind === 'update';
    let vaultSelect = '';
    if (!isUpdate) {
      const vaults = (await bg({ type: 'getVaults' }))?.vaults || [];
      if (vaults.length > 1) {
        const multiAcct = new Set(vaults.map(v => v.accountId)).size > 1;
        vaultSelect = `<select class="sm-save-field" id="sm-save-vault">` +
          vaults.map(v => `<option value="${esc(v.id)}">${esc(v.name)}${multiAcct && v.accountEmail ? ' · ' + esc(v.accountEmail) : ''}</option>`).join('') +
          `</select>`;
      }
    }
    const site = (isUpdate && pending.title) || pending.site || location.hostname;
    saveBannerEl = document.createElement('div');
    saveBannerEl.className = 'sm-save';
    saveBannerEl.innerHTML = `
      <div class="sm-save-head">
        <div class="sm-save-icon">${LOGO_SVG}</div>
        <div>
          <div class="sm-save-title">${esc(isUpdate ? t('save.title.update') : t('save.title.new'))}</div>
          <div class="sm-save-site">${esc(site)}</div>
        </div>
      </div>
      ${isUpdate
        ? `<div class="sm-save-site" style="margin-bottom:8px">${esc(pending.username || t('save.noUser'))}</div>`
        : `<input class="sm-save-field" id="sm-save-user" value="${esc(pending.username || '')}" placeholder="${esc(t('save.userPh'))}">`}
      ${vaultSelect}
      <div class="sm-save-actions">
        <button type="button" class="sm-btn primary" data-act="save">${esc(isUpdate ? t('save.update') : t('save.save'))}</button>
        <button type="button" class="sm-btn" data-act="dismiss">${esc(t('save.dismiss'))}</button>
        ${isUpdate ? '' : `<button type="button" class="sm-btn ghost" data-act="never">${esc(t('save.never'))}</button>`}
      </div>
    `;
    rootEl.appendChild(saveBannerEl);
    saveBannerEl.addEventListener('click', async e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (!act) return;
      if (act === 'save') {
        const vaultId = saveBannerEl.querySelector('#sm-save-vault')?.value;
        const username = saveBannerEl.querySelector('#sm-save-user')?.value;
        removeSaveBanner();
        const res = await bg({ type: 'commitPendingSave', vaultId, username });
        if (res?.ok) showToast(res.updated ? t('save.updated') : t('save.saved'));
        else showToast(t('save.failed', { err: res?.error || '' }), true);
      } else if (act === 'dismiss') {
        removeSaveBanner();
        bg({ type: 'dismissPendingSave' });
      } else if (act === 'never') {
        removeSaveBanner();
        bg({ type: 'dismissPendingSave', never: true });
      }
    });
    setTimeout(removeSaveBanner, 30000);
  }

  function removeSaveBanner() {
    if (saveBannerEl) { saveBannerEl.remove(); saveBannerEl = null; }
  }

  function extractSiteName() {
    const hostname = location.hostname.replace(/^www\./, '');
    const parts = hostname.split('.');
    if (parts.length >= 2) {
      const s = parts[parts.length - 2];
      return s.charAt(0).toUpperCase() + s.slice(1);
    }
    return hostname;
  }

  function showToast(msg, isError = false) {
    ensureShadow();
    const el = document.createElement('div');
    el.className = 'sm-toast' + (isError ? ' err' : '');
    el.innerHTML = `${LOGO_SVG}<span>${esc(msg)}</span>`;
    toastLayer.appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }

  // --- Passkey relay (top frame only) ---
  let passthroughNative = false;
  let conditional = null;

  function respondToPage(id, result) {
    if (!id || location.origin === 'null') return;
    window.postMessage({ [PK_NS]: true, dir: 'res', id, result }, location.origin);
  }

  if (window === window.top) {
    window.addEventListener('message', ev => {
      if (ev.source !== window || location.origin === 'null') return;
      const d = ev.data;
      if (!d || d[PK_NS] !== true || d.dir !== 'req') return;
      handlePasskeyReq(d).catch(() => respondToPage(d.id, { cancelled: true }));
    });
  }

  async function handlePasskeyReq(d) {
    if (passthroughNative) {
      if (d.kind !== 'abortConditional') respondToPage(d.id, { fallbackNative: true });
      return;
    }
    if (d.kind === 'create') {
      const p = d.payload;
      const status = await bg({ type: 'getStatus' });
      if (!status?.loggedIn) return pkLockedDialog(() => respondToPage(d.id, { fallbackNative: true }), () => respondToPage(d.id, { cancelled: true }));
      const vaults = (await bg({ type: 'getVaults' }))?.vaults || [];
      if (!vaults.length) return respondToPage(d.id, { fallbackNative: true });
      pkCreateDialog(p, vaults,
        async vaultId => {
          const res = await bg({ type: 'passkeyRegister', ...p, vaultId });
          respondToPage(d.id, res?.locked ? { cancelled: true } : res);
        },
        () => respondToPage(d.id, { cancelled: true }));
    } else if (d.kind === 'get') {
      const p = d.payload;
      const cand = await bg({ type: 'passkeyCandidates', rpId: p.rpId, allowCredentialIds: p.allowCredentialIds });
      if (cand?.locked) return pkLockedDialog(() => respondToPage(d.id, { fallbackNative: true }), () => respondToPage(d.id, { cancelled: true }));
      if (cand?.securityError) return respondToPage(d.id, { securityError: true });
      if (!cand?.items?.length) return respondToPage(d.id, { fallbackNative: true });
      pkPickerDialog(cand.rpId, cand.items,
        async (itemId, accountId) => respondToPage(d.id, await bg({ type: 'passkeyAssert', rpId: p.rpId, challenge: p.challenge, itemId, accountId })),
        () => respondToPage(d.id, { cancelled: true }));
    } else if (d.kind === 'getConditional') {
      const p = d.payload;
      const cand = await bg({ type: 'passkeyCandidates', rpId: p.rpId, allowCredentialIds: p.allowCredentialIds });
      disarmConditional();
      if (cand?.locked || cand?.securityError || !cand?.items?.length) {
        conditional = { id: d.id, challenge: p.challenge, items: [] };
        return;
      }
      conditional = { id: d.id, challenge: p.challenge, rpId: p.rpId, items: cand.items };
      document.addEventListener('focusin', onConditionalFocus, true);
      if (isWebauthnField(document.activeElement)) showConditionalDropdown(document.activeElement);
    } else if (d.kind === 'abortConditional') {
      if (conditional && d.payload && conditional.challenge === d.payload.challenge) {
        disarmConditional();
        conditional = null;
      }
    }
  }

  function isWebauthnField(el) {
    return el?.tagName === 'INPUT' && (el.getAttribute('autocomplete') || '').toLowerCase().includes('webauthn');
  }
  function onConditionalFocus(e) {
    if (conditional?.items?.length && isWebauthnField(e.target)) showConditionalDropdown(e.target);
  }
  function disarmConditional() {
    document.removeEventListener('focusin', onConditionalFocus, true);
    if (pkDropdownEl) { pkDropdownEl.remove(); pkDropdownEl = null; }
  }
  function removePkOverlay() { if (pkOverlayEl) { pkOverlayEl.remove(); pkOverlayEl = null; } }

  function pkModal(inner) {
    ensureShadow();
    removePkOverlay();
    pkOverlayEl = document.createElement('div');
    pkOverlayEl.className = 'sm-modal-bg';
    pkOverlayEl.innerHTML = `<div class="sm-modal" role="dialog" aria-modal="true"><div class="sm-modal-brand">${LOGO_SVG}<span>Sésamo</span></div>${inner}</div>`;
    rootEl.appendChild(pkOverlayEl);
    return pkOverlayEl;
  }

  function pkCreateDialog(payload, vaults, onConfirm, onCancel) {
    const rpId = payload.rpId || location.hostname;
    const account = payload.userName || payload.userDisplayName || '';
    const multiAcct = new Set(vaults.map(v => v.accountId)).size > 1;
    const options = vaults.map(v => `<option value="${esc(v.id)}">${esc(v.name)}${v.team_id ? ' · ' + esc(t('pk.shared')) : ''}${multiAcct && v.accountEmail ? ' · ' + esc(v.accountEmail) : ''}</option>`).join('');
    const modal = pkModal(`
      <div class="sm-modal-title">${esc(t('pk.createTitle'))}</div>
      <div class="sm-modal-sub">${esc(t('pk.createFor', { rp: rpId }))}${account ? ' · ' + esc(account) : ''}</div>
      <label class="sm-modal-label">${esc(t('pk.saveTo'))}</label>
      <select class="sm-save-field" id="sm-pk-vault">${options}</select>
      <div class="sm-modal-actions">
        <button type="button" class="sm-btn" data-act="cancel">${esc(t('pk.cancel'))}</button>
        <button type="button" class="sm-btn primary" data-act="confirm">${esc(t('pk.create'))}</button>
      </div>
    `);
    modal.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (e.target === pkOverlayEl || act === 'cancel') { removePkOverlay(); onCancel(); }
      else if (act === 'confirm') { const id = modal.querySelector('#sm-pk-vault')?.value; removePkOverlay(); onConfirm(id); }
    });
  }

  function pkPickerDialog(rpId, items, onPick, onCancel) {
    const rows = items.map(it => `
      <button type="button" class="sm-dd-row" data-id="${esc(it.itemId)}" data-acct="${esc(it.accountId || '')}">
        <div class="sm-dd-avatar">${esc((it.title || rpId)[0].toUpperCase())}</div>
        <div class="sm-dd-info"><div class="sm-dd-title">${esc(it.title || rpId)}</div><div class="sm-dd-sub">${esc([it.userName || '', it.accountEmail || ''].filter(Boolean).join(' · '))}</div></div>
      </button>`).join('');
    const modal = pkModal(`
      <div class="sm-modal-title">${esc(t('pk.useTitle'))}</div>
      <div class="sm-modal-sub">${esc(t('pk.useFor', { rp: rpId }))}</div>
      <div class="sm-modal-list">${rows}</div>
      <div class="sm-modal-actions"><button type="button" class="sm-btn" data-act="cancel">${esc(t('pk.cancel'))}</button></div>
    `);
    modal.addEventListener('click', e => {
      if (e.target === pkOverlayEl || e.target.closest('[data-act="cancel"]')) { removePkOverlay(); onCancel(); return; }
      const btn = e.target.closest('.sm-dd-row');
      if (btn) { removePkOverlay(); onPick(btn.dataset.id, btn.dataset.acct); }
    });
  }

  function pkLockedDialog(onFallback, onCancel) {
    const modal = pkModal(`
      <div class="sm-modal-title">${esc(t('pk.lockedTitle'))}</div>
      <div class="sm-modal-sub">${esc(t('pk.lockedBody'))}</div>
      <div class="sm-modal-actions">
        <button type="button" class="sm-btn" data-act="cancel">${esc(t('pk.cancel'))}</button>
        <button type="button" class="sm-btn primary" data-act="fallback">${esc(t('pk.useBrowser'))}</button>
      </div>
    `);
    modal.addEventListener('click', e => {
      const act = e.target.closest('[data-act]')?.dataset.act;
      if (e.target === pkOverlayEl || act === 'cancel') { removePkOverlay(); onCancel(); }
      else if (act === 'fallback') { removePkOverlay(); onFallback(); }
    });
  }

  function showConditionalDropdown(field) {
    if (!conditional?.items?.length) return;
    ensureShadow();
    if (pkDropdownEl) pkDropdownEl.remove();
    pkDropdownEl = document.createElement('div');
    pkDropdownEl.className = 'sm-dd';
    pkDropdownEl.innerHTML = `<div class="sm-dd-head"><div class="sm-dd-brand">${LOGO_SVG}<span>${esc(t('pk.useTitle'))}</span></div></div>` +
      `<div class="sm-dd-list">${conditional.items.map(it => `
        <button type="button" class="sm-dd-row" data-id="${esc(it.itemId)}" data-acct="${esc(it.accountId || '')}">
          <div class="sm-dd-avatar">${esc((it.title || conditional.rpId)[0].toUpperCase())}</div>
          <div class="sm-dd-info"><div class="sm-dd-title">${esc(it.title || conditional.rpId)}</div><div class="sm-dd-sub">${esc([it.userName || '', it.accountEmail || ''].filter(Boolean).join(' · '))}</div></div>
        </button>`).join('')}</div>`;
    const r = field.getBoundingClientRect();
    pkDropdownEl.style.left = r.left + 'px';
    pkDropdownEl.style.top = (r.bottom + 4) + 'px';
    pkDropdownEl.style.width = Math.max(r.width, 280) + 'px';
    rootEl.appendChild(pkDropdownEl);
    pkDropdownEl.addEventListener('mousedown', async e => {
      e.preventDefault();
      const btn = e.target.closest('.sm-dd-row');
      if (!btn || !conditional) return;
      const cur = conditional;
      disarmConditional();
      conditional = null;
      respondToPage(cur.id, await bg({ type: 'passkeyAssert', rpId: cur.rpId, challenge: cur.challenge, itemId: btn.dataset.id, accountId: btn.dataset.acct }));
    });
  }

  // --- Messages from background / popup ---
  chrome.runtime.onMessage.addListener((msg) => {
    if (passthroughNative) return;
    if (msg.type === 'fill') {
      if (typeof msg.clipboardClearSeconds === 'number') clipboardClearSeconds = msg.clipboardClearSeconds;
      const anchor = (document.activeElement?.tagName === 'INPUT' && classifyField(document.activeElement))
        ? document.activeElement : null;
      applyLogin({ username: msg.username, password: msg.password, totp: msg.totp }, anchor);
    } else if (msg.type === 'fillCard' && msg.card) {
      applyCard(msg.card, document.activeElement?.tagName === 'INPUT' ? document.activeElement : null);
    } else if (msg.type === 'insertGenerated' && msg.password) {
      const target = document.activeElement?.tagName === 'INPUT' ? document.activeElement : bestPasswordField(document);
      if (target) applyGeneratedPassword(target, msg.password);
    } else if (msg.type === 'openDropdown') {
      const target = (document.activeElement?.tagName === 'INPUT' && classifyField(document.activeElement))
        ? document.activeElement
        : [...tracked.keys()][0];
      if (target) openDropdown(target);
    }
  });

  // --- Global listeners ---
  function wireListeners() {
    document.addEventListener('focusin', e => {
      const el = e.composedPath ? e.composedPath()[0] : e.target;
      if (el?.tagName === 'INPUT') {
        const kind = classifyField(el);
        if (kind) {
          if (!tracked.has(el)) scanFields();
          if (inlineEnabled) openDropdown(el, { fromFocus: true });
        } else {
          closeDropdown();
        }
      }
    }, true);

    document.addEventListener('mousedown', e => {
      if (e.target === hostEl) return;
      if (dropdownEl && activeField && e.target !== activeField) closeDropdown();
    }, true);

    document.addEventListener('keydown', e => {
      if (dropdownEl && ddItems.length) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          setSelected((ddSelected + 1) % ddItems.length);
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          setSelected(ddSelected <= 0 ? ddItems.length - 1 : ddSelected - 1);
          return;
        }
        if (e.key === 'Enter' && ddSelected >= 0) {
          e.preventDefault();
          ddItems[ddSelected].onSelect();
          return;
        }
        if (e.key === 'Escape' || e.key === 'Tab') {
          closeDropdown();
        }
      } else if (e.key === 'Escape' && dropdownEl) {
        closeDropdown();
      }
      const el = e.target;
      if (e.key === 'Enter' && el?.tagName === 'INPUT' && el.type === 'password' && el.value) {
        captureAndStage(el.closest('form') || document);
        scheduleSameDocumentBanner();
      }
    }, true);

    document.addEventListener('input', e => {
      const el = e.target;
      if (el?.tagName === 'INPUT' && el.value && classifyField(el) === 'username') {
        lastTypedUsername = el.value;
      }
    }, true);

    document.addEventListener('submit', e => {
      if (e.target instanceof HTMLFormElement) {
        captureAndStage(e.target);
        scheduleSameDocumentBanner();
      }
    }, true);

    document.addEventListener('click', e => {
      const btn = e.target?.closest?.('button, input[type="submit"], [role="button"]');
      if (!btn) return;
      const form = btn.closest('form');
      const scope = form || document;
      if (!bestPasswordField(scope)) return;
      captureAndStage(scope);
      if (looksLikeSubmit(btn, form)) scheduleSameDocumentBanner();
    }, true);

    window.addEventListener('scroll', schedulePosition, { capture: true, passive: true });
    window.addEventListener('resize', schedulePosition, { passive: true });

    let scanTimer = null;
    const observer = new MutationObserver(() => {
      clearTimeout(scanTimer);
      scanTimer = setTimeout(scanFields, 180);
    });
    if (document.body) observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'style', 'class', 'hidden'] });
  }

  async function init() {
    const info = await bg({ type: 'getPageInit' });
    passthroughNative = !!info?.passthrough;
    if (window === window.top && location.origin !== 'null') {
      window.postMessage({ [PK_NS]: true, dir: 'ready' }, location.origin);
    }
    if (passthroughNative) return;

    applyTheme(info?.theme || 'orange');
    inlineEnabled = info?.inlineAutofill !== false;
    cachedLoggedIn = !!info?.loggedIn;
    if (typeof info?.clipboardClearSeconds === 'number') clipboardClearSeconds = info.clipboardClearSeconds;

    if (cachedLoggedIn) {
      bg({ type: 'getMatchingItems' }).then(r => {
        cachedMatchCount = r?.items?.length || 0;
        positionBadges();
      });
    }

    wireListeners();
    scanFields();
    if (window === window.top) offerPendingSave();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
