// admin.js — the admin panel (ADMIN_EMAILS only): a full-window mode with its
// own sidebar (back button + pages) replacing the vault/team navigation.
//
// Pages:
//   appearance  instance-wide default theme
//   access      invitation-only switch
//   users       directory of every account + "send reset link" per user
//   analytics   usage counters the server can compute from row metadata
//
// Pure ES module: everything that touches app state (api, t, toast, hash
// routing) is injected through initAdmin(), so the formatting helpers below
// stay testable under Node.

export const ADMIN_PAGES = ['appearance', 'access', 'users', 'analytics'];

let deps = null;
let active = false;
let currentPage = null;
let usersCache = [];
let resetTarget = null; // user row the confirm modal is about

export function initAdmin(d) {
  deps = d;
  const $ = (id) => document.getElementById(id);

  $('btn-admin-back').addEventListener('click', () => deps.leave());
  document.querySelectorAll('#admin-nav .sidebar-item').forEach(btn => {
    btn.addEventListener('click', () => deps.openPage(btn.dataset.adminPage));
  });
  $('btn-admin-menu').addEventListener('click', () => deps.openMobileSidebar());

  $('btn-admin-save-theme').addEventListener('click', saveTheme);
  $('btn-admin-save-access').addEventListener('click', saveAccess);
  $('btn-admin-invite').addEventListener('click', inviteUser);
  $('admin-invite-email').addEventListener('keydown', e => { if (e.key === 'Enter') inviteUser(); });
  $('admin-users-search').addEventListener('input', () => renderUsers());
  $('btn-admin-users-refresh').addEventListener('click', () => loadUsers(true));
  $('admin-users-body').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-reset-user]');
    if (!btn) return;
    const user = usersCache.find(u => u.id === btn.dataset.resetUser);
    if (user) openResetConfirm(user);
  });
  $('btn-admin-reset-cancel').addEventListener('click', () => deps.closeModal('modal-admin-reset'));
  $('btn-admin-reset-send').addEventListener('click', sendResetLink);
}

export function isAdminMode() { return active; }

// Switches the shell into admin mode and renders the requested page.
export async function enterAdmin(page) {
  if (!ADMIN_PAGES.includes(page)) page = 'appearance';
  const layout = document.getElementById('main-app');
  layout.classList.add('admin-mode');
  document.getElementById('admin-panel').style.display = '';
  active = true;
  currentPage = page;

  document.querySelectorAll('#admin-nav .sidebar-item').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.adminPage === page);
  });
  document.querySelectorAll('.admin-page').forEach(p => {
    p.style.display = p.dataset.adminPage === page ? '' : 'none';
  });
  document.getElementById('admin-page-title').textContent = deps.t('admin.page.' + page);
  deps.closeMobileSidebar();

  if (page === 'appearance') await loadTheme();
  if (page === 'access') await loadAccess();
  if (page === 'users') await loadUsers();
  if (page === 'analytics') await loadAnalytics();
}

export function exitAdmin() {
  if (!active) return;
  active = false;
  currentPage = null;
  document.getElementById('main-app').classList.remove('admin-mode');
  document.getElementById('admin-panel').style.display = 'none';
}

// --- Appearance ---------------------------------------------------------------

async function loadTheme() {
  const sel = document.getElementById('admin-default-theme');
  sel.value = localStorage.getItem('mp-skin-default') === 'light' ? 'light' : 'orange';
  try {
    const s = await deps.api('GET', '/api/admin/settings');
    sel.value = s?.default_theme === 'light' ? 'light' : 'orange';
  } catch (e) {
    deps.toast(e.message, true);
  }
}

async function saveTheme() {
  const sel = document.getElementById('admin-default-theme');
  const btn = document.getElementById('btn-admin-save-theme');
  btn.disabled = true;
  try {
    const saved = await deps.api('PUT', '/api/admin/settings', { default_theme: sel.value });
    deps.rememberDefaultSkin(saved?.default_theme);
    deps.toast(deps.t('toast.saved'));
  } catch (e) {
    deps.toast(e.message, true);
  } finally {
    btn.disabled = false;
  }
}

// --- Access (invitation-only switch) -----------------------------------------

function renderAccessStatus(on) {
  document.getElementById('admin-access-status').textContent = deps.t(on ? 'admin.access.on' : 'admin.access.off');
}

async function loadAccess() {
  const box = document.getElementById('admin-require-invitation');
  try {
    const s = await deps.api('GET', '/api/admin/settings');
    box.checked = s?.require_invitation === true;
    renderAccessStatus(box.checked);
  } catch (e) {
    deps.toast(e.message, true);
  }
}

async function saveAccess() {
  const box = document.getElementById('admin-require-invitation');
  const btn = document.getElementById('btn-admin-save-access');
  btn.disabled = true;
  try {
    const saved = await deps.api('PUT', '/api/admin/settings', { require_invitation: box.checked });
    box.checked = saved?.require_invitation === true;
    renderAccessStatus(box.checked);
    deps.rememberAuthMode({ requireInvitation: box.checked });
    deps.toast(deps.t('toast.saved'));
  } catch (e) {
    deps.toast(e.message, true);
  } finally {
    btn.disabled = false;
  }
}

// --- Users ------------------------------------------------------------------

async function inviteUser() {
  const input = document.getElementById('admin-invite-email');
  const email = input.value.trim();
  if (!email) return deps.toast(deps.t('toast.fillAllFields'), true);
  const btn = document.getElementById('btn-admin-invite');
  btn.disabled = true;
  try {
    const res = await deps.api('POST', '/api/admin/users/invite', { email });
    deps.toast(deps.t('toast.invited', { email: res.email }));
    input.value = '';
    await loadUsers(true);
  } catch (e) {
    deps.toast(e.status === 409 ? deps.t('toast.inviteExists', { email }) : e.message, true);
  } finally {
    btn.disabled = false;
  }
}

async function loadUsers(force = false) {
  const body = document.getElementById('admin-users-body');
  if (force || !usersCache.length) {
    body.innerHTML = `<tr><td colspan="6" class="admin-empty"><div class="spinner"></div></td></tr>`;
    try {
      const res = await deps.api('GET', '/api/admin/users');
      usersCache = res?.users || [];
    } catch (e) {
      usersCache = [];
      body.innerHTML = `<tr><td colspan="6" class="admin-empty">${deps.esc(e.message)}</td></tr>`;
      return;
    }
  }
  renderUsers();
}

// Case-insensitive match on email or display name.
export function filterUsers(users, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return users;
  return users.filter(u =>
    (u.email || '').toLowerCase().includes(q) ||
    (u.display_name || '').toLowerCase().includes(q));
}

function renderUsers() {
  const { t, esc, icon, formatRelative, getLocale } = deps;
  const q = document.getElementById('admin-users-search').value;
  const rows = filterUsers(usersCache, q);
  document.getElementById('admin-users-count').textContent = t('admin.users.count', { n: rows.length, total: usersCache.length });

  const body = document.getElementById('admin-users-body');
  if (!rows.length) {
    body.innerHTML = `<tr><td colspan="6" class="admin-empty">${esc(t('admin.users.empty'))}</td></tr>`;
    return;
  }
  body.innerHTML = rows.map(u => {
    const badges = [];
    if (u.is_admin) badges.push(`<span class="badge-role badge-admin">${esc(t('admin.users.badge.admin'))}</span>`);
    if (!u.encryption_setup) badges.push(`<span class="badge-role badge-member">${esc(t('admin.users.badge.notSetUp'))}</span>`);
    if (u.pending_reset_at) badges.push(`<span class="badge-role badge-pending" title="${esc(formatRelative(u.pending_reset_at))}">${esc(t('admin.users.badge.resetPending'))}</span>`);
    const name = u.display_name && u.display_name !== u.email ? esc(u.display_name) : '';
    const created = new Date(u.created_at).toLocaleDateString(getLocale());
    const activity = u.last_activity_at ? formatRelative(u.last_activity_at) : t('admin.users.noActivity');
    const resetLabel = u.pending_reset_at ? t('admin.users.resendReset') : t('admin.users.sendReset');
    const canReset = u.encryption_setup;
    return `<tr>
      <td class="admin-user-cell">
        <div class="admin-user-name">${name || esc(u.email)}</div>
        ${name ? `<div class="admin-user-email">${esc(u.email)}</div>` : ''}
        <div class="admin-user-badges">${badges.join(' ')}</div>
      </td>
      <td class="num">${u.team_count}</td>
      <td class="num">${u.vault_count}</td>
      <td class="num" title="${esc(t('admin.users.passkeysDevices'))}">${u.passkey_count} / ${u.device_count}</td>
      <td class="admin-muted">${esc(created)}<br><span class="admin-user-email">${esc(activity)}</span></td>
      <td class="admin-actions">
        <button class="btn btn-secondary btn-small" data-reset-user="${esc(u.id)}" ${canReset ? '' : 'disabled'} title="${esc(canReset ? t('admin.users.sendReset.hint') : t('admin.users.badge.notSetUp'))}">${icon('mail', { size: 13 })} ${esc(resetLabel)}</button>
      </td>
    </tr>`;
  }).join('');
}

function openResetConfirm(user) {
  resetTarget = user;
  document.getElementById('admin-reset-target').textContent = user.email;
  document.getElementById('admin-reset-pending-note').style.display = user.pending_reset_at ? '' : 'none';
  deps.openModal('modal-admin-reset');
}

async function sendResetLink() {
  if (!resetTarget) return;
  const btn = document.getElementById('btn-admin-reset-send');
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div>';
  try {
    const res = await deps.api('POST', `/api/admin/users/${encodeURIComponent(resetTarget.id)}/reset-request`);
    deps.toast(deps.t('toast.adminResetSent', { email: res.email }));
    deps.closeModal('modal-admin-reset');
    // Reflect the pending badge without a round-trip.
    const row = usersCache.find(u => u.id === resetTarget.id);
    if (row) row.pending_reset_at = new Date().toISOString();
    renderUsers();
  } catch (e) {
    deps.toast(deps.t('toast.resetFailed', { error: e.message }), true);
  } finally {
    btn.disabled = false;
    btn.textContent = deps.t('admin.reset.send');
    resetTarget = null;
  }
}

// --- Analytics ----------------------------------------------------------------

async function loadAnalytics() {
  const root = document.getElementById('admin-analytics');
  root.innerHTML = `<div class="admin-empty"><div class="spinner"></div></div>`;
  try {
    const snap = await deps.api('GET', '/api/admin/analytics');
    root.innerHTML = renderAnalytics(snap, deps);
  } catch (e) {
    root.innerHTML = `<div class="admin-empty">${deps.esc(e.message)}</div>`;
  }
}

// 1284 -> "1284", 12900 -> "12.9K", 4200000 -> "4.2M" (locale-aware decimals).
export function compactNumber(n, locale = 'es') {
  const v = Number(n) || 0;
  if (Math.abs(v) < 10000) return v.toLocaleString(locale);
  try {
    return new Intl.NumberFormat(locale, { notation: 'compact', maximumFractionDigits: 1 }).format(v);
  } catch {
    return String(v);
  }
}

// "2026-09-01T00:00:00Z" -> "sep 26" (short month + 2-digit year).
export function monthLabel(iso, locale = 'es') {
  const d = new Date(iso);
  if (!isFinite(d.getTime())) return '';
  try {
    return new Intl.DateTimeFormat(locale, { month: 'short', year: '2-digit', timeZone: 'UTC' }).format(d).replace('.', '');
  } catch {
    return iso.slice(0, 7);
  }
}

// Nice upper bound for a column chart axis: 0..max rounded up to 1/2/5×10^k.
export function niceMax(max) {
  if (!(max > 0)) return 1;
  const pow = Math.pow(10, Math.floor(Math.log10(max)));
  for (const m of [1, 2, 5, 10]) {
    if (m * pow >= max) return m * pow;
  }
  return 10 * pow;
}

function statTile(label, value, sub, locale) {
  return `<div class="stat-tile">
    <div class="stat-label">${label}</div>
    <div class="stat-value">${compactNumber(value, locale)}</div>
    ${sub ? `<div class="stat-sub">${sub}</div>` : ''}
  </div>`;
}

// Single-series column chart: <=24px columns growing from one baseline,
// rounded data-end, hairline gridlines, the extreme labeled directly and the
// rest carried by per-column hover titles and the table view below.
export function columnChart(series, { title, locale = 'es', esc = (s) => s, tableLabel = 'Table' } = {}) {
  const max = Math.max(0, ...series.map(s => s.count));
  const top = niceMax(max);
  const maxIdx = series.findIndex(s => s.count === max);
  const cols = series.map((s, i) => {
    const h = top ? Math.round((s.count / top) * 100) : 0;
    const label = monthLabel(s.month, locale);
    const showValue = i === maxIdx && max > 0;
    return `<div class="col" title="${esc(label)}: ${s.count}">
      ${showValue ? `<span class="col-value">${compactNumber(s.count, locale)}</span>` : ''}
      <div class="col-bar" style="height:${h}%"></div>
      <span class="col-label">${esc(label)}</span>
    </div>`;
  }).join('');
  const ticks = [top, top / 2, 0].map(v => `<span>${compactNumber(v, locale)}</span>`).join('');
  const tableRows = series.map(s => `<tr><td>${esc(monthLabel(s.month, locale))}</td><td class="num">${s.count}</td></tr>`).join('');
  return `<section class="chart-card">
    <h4 class="chart-title">${esc(title)}</h4>
    <div class="chart">
      <div class="chart-y">${ticks}</div>
      <div class="chart-plot"><div class="chart-grid"><i></i><i></i><i></i></div><div class="chart-cols">${cols}</div></div>
    </div>
    <details class="chart-table"><summary>${esc(tableLabel)}</summary>
      <table><tbody>${tableRows}</tbody></table>
    </details>
  </section>`;
}

export function renderAnalytics(snap, { t, esc, getLocale }) {
  const locale = getLocale();
  const pct = snap.users_total ? Math.round((snap.users_set_up / snap.users_total) * 100) : 0;
  const tiles = [
    statTile(esc(t('admin.analytics.users')), snap.users_total, esc(t('admin.analytics.usersSetUp', { n: snap.users_set_up, pct })), locale),
    statTile(esc(t('admin.analytics.active30d')), snap.users_active_30d, esc(t('admin.analytics.active30d.sub')), locale),
    statTile(esc(t('admin.analytics.items')), snap.items_total, esc(t('admin.analytics.itemsUpdated30d', { n: snap.items_updated_30d })), locale),
    statTile(esc(t('admin.analytics.vaults')), snap.vaults_personal + snap.vaults_team, esc(t('admin.analytics.vaultsSplit', { personal: snap.vaults_personal, team: snap.vaults_team })), locale),
    statTile(esc(t('admin.analytics.teams')), snap.teams_total, '', locale),
    statTile(esc(t('admin.analytics.passkeys')), snap.passkeys_total, '', locale),
    statTile(esc(t('admin.analytics.devices')), snap.devices_active, '', locale),
    statTile(esc(t('admin.analytics.shareLinks')), snap.share_links_active, esc(t('admin.analytics.shareLinks.sub')), locale),
  ].join('');
  return `<div class="stat-grid">${tiles}</div>
    <div class="chart-row">
      ${columnChart(snap.signups_by_month || [], { title: t('admin.analytics.signupsByMonth'), locale, esc, tableLabel: t('admin.analytics.tableView') })}
      ${columnChart(snap.items_by_month || [], { title: t('admin.analytics.itemsByMonth'), locale, esc, tableLabel: t('admin.analytics.tableView') })}
    </div>
    <p class="admin-footnote">${esc(t('admin.analytics.footnote'))}</p>`;
}

// --- Public reset link screen (#/reset/<token>) -------------------------------
// Not admin-only: the account owner lands here from the emailed link, usually
// logged out. Renders into the given container.

export async function renderResetLinkScreen(container, token, { api, t, esc, icon, toast }) {
  container.innerHTML = `<div class="admin-empty"><div class="spinner"></div></div>`;
  let info;
  try {
    info = await api('GET', `/auth/reset/${encodeURIComponent(token)}`);
  } catch {
    container.innerHTML = `
      <p>${esc(t('resetLink.invalid'))}</p>
      <p><a class="link-btn" href="#/login">${esc(t('recover.backToLogin'))}</a></p>`;
    return;
  }
  container.innerHTML = `
    <p>${esc(t('resetLink.intro', { admin: info.requested_by, email: info.email }))}</p>
    <ul class="reset-consequences">
      <li>${esc(t('reset.lossPersonal'))}</li>
      <li>${esc(t('reset.keepShared'))}</li>
      <li>${esc(t('reset.devices'))}</li>
    </ul>
    <p class="form-hint">${esc(t('resetLink.haveKey'))}</p>
    <div class="form-group">
      <label>${esc(t('reset.confirmLabel'))}</label>
      <input type="email" id="reset-link-confirm-email" placeholder="${esc(info.email)}" autocomplete="off">
    </div>
    <button class="btn btn-danger" id="btn-reset-link-confirm">${esc(t('reset.submit'))}</button>
    <p><a class="link-btn" href="#/login">${esc(t('recover.backToLogin'))}</a></p>`;

  container.querySelector('#btn-reset-link-confirm').addEventListener('click', async () => {
    const typed = container.querySelector('#reset-link-confirm-email').value.trim().toLowerCase();
    if (typed !== String(info.email).toLowerCase()) {
      container.querySelector('#reset-link-confirm-email').focus();
      return toast(t('toast.resetEmailMismatch'), true);
    }
    const btn = container.querySelector('#btn-reset-link-confirm');
    btn.disabled = true;
    btn.innerHTML = '<div class="spinner"></div>';
    try {
      await api('POST', `/auth/reset/${encodeURIComponent(token)}/confirm`);
      container.innerHTML = `
        <div class="wt-allclear">${icon('check', { size: 16 })} ${esc(t('resetLink.done'))}</div>
        <p>${esc(t('resetLink.next'))}</p>
        <p><a class="btn btn-primary" href="#/login">${esc(t('auth.login'))}</a></p>`;
    } catch (e) {
      btn.disabled = false;
      btn.textContent = t('reset.submit');
      toast(t('toast.resetFailed', { error: e.message }), true);
    }
  });
}
