// ============================================================
// Sésamo — Popup Script (ES module)
// ============================================================

import { domainsMatchItem } from './domain.js';
import { expiryFromDays, keyStatus } from './integration-key.js';
import { extractTotpConfig, generateTOTP } from './totp.js';
import { generatePassword, generatePassphrase, passwordStrength } from './generator.js';

const $ = id => document.getElementById(id);

const STRINGS = {
  es: {
    'login.sub': 'Conocimiento cero: tus datos se cifran en tu dispositivo.',
    'login.email': 'Email',
    'login.master': 'Contraseña maestra',
    'login.cta': 'Entrar',
    'login.server': 'Servidor',
    'login.serverHint': 'Por defecto usa https://opensesamo.com.',
    'login.linkCode': 'Vincular con código QR o token',
    'login.linkCodePh': 'Pega el código o token mpd_…',
    'login.linkCta': 'Verificar y vincular',
    'login.errUrl': 'Introduce la URL del servidor',
    'login.errCreds': 'Introduce email y contraseña',
    'login.errLogin': 'No se pudo iniciar sesión',
    'login.or': 'o',
    'login.continueWith': 'Continuar con {name}',
    'login.ssoFailed': 'No se pudo iniciar sesión con {name}',
    'login.needsSetup': 'Tu cuenta aún no tiene contraseña maestra. Entra en la web para crearla y vuelve a intentarlo.',
    'login.openWeb': 'Abrir Sésamo en la web',
    'unlock.cta': 'Desbloquear',
    'unlock.back': 'Usar otra cuenta',
    'unlock.wrong': 'Contraseña maestra incorrecta',
    'main.search': 'Buscar en tu bóveda…',
    'main.thisSite': 'Este sitio',
    'main.all': 'Todos los elementos',
    'main.allVaults': 'Todas las bóvedas',
    'main.empty': 'No hay resultados',
    'main.new': 'Nuevo elemento',
    'main.generator': 'Generador',
    'main.web': 'Web',
    'main.settings': 'Ajustes',
    'main.refresh': 'Sincronizar',
    'main.lock': 'Bloquear',
    'main.fill': 'Rellenar',
    'main.copyUser': 'Copiar usuario',
    'main.copyPw': 'Copiar contraseña',
    'cat.all': 'Todo',
    'cat.login': 'Logins',
    'cat.card': 'Tarjetas',
    'cat.note': 'Notas',
    'cat.identity': 'Identidad',
    'cat.other': 'Otro',
    'detail.back': 'Volver',
    'detail.fill': 'Autocompletar en la página',
    'detail.fillCard': 'Rellenar tarjeta en la página',
    'detail.user': 'Usuario',
    'detail.password': 'Contraseña',
    'detail.totp': 'Código 2FA (TOTP)',
    'detail.web': 'Sitio web',
    'detail.notes': 'Notas',
    'detail.tags': 'Etiquetas',
    'detail.passkey': 'Passkey',
    'detail.attachments': 'Adjuntos',
    'detail.fav': 'Favorito',
    'detail.edit': 'Editar',
    'detail.delete': 'Eliminar',
    'detail.confirmDel': '¿Eliminar «{title}»? No se puede deshacer.',
    'card.holder': 'Titular',
    'card.number': 'Número',
    'card.exp': 'Caducidad',
    'card.cvv': 'CVV',
    'card.brand': 'Red / banco',
    'card.pin': 'PIN',
    'id.fullname': 'Nombre completo',
    'id.email': 'Email',
    'id.phone': 'Teléfono',
    'id.company': 'Empresa',
    'id.address': 'Dirección',
    'edit.newTitle': 'Nuevo elemento',
    'edit.editTitle': 'Editar elemento',
    'edit.vault': 'Bóveda',
    'edit.title': 'Título',
    'edit.tags': 'Etiquetas (separadas por coma)',
    'edit.errTitle': 'Introduce un título',
    'actions.copy': 'Copiar',
    'actions.copied': 'Copiado',
    'actions.copiedClear': 'Copiado · se borra en {s} s',
    'actions.show': 'Ver',
    'actions.hide': 'Ocultar',
    'actions.open': 'Abrir',
    'actions.save': 'Guardar',
    'actions.cancel': 'Cancelar',
    'actions.remove': 'Quitar',
    'gen.title': 'Generador',
    'gen.modePw': 'Contraseña',
    'gen.modePhrase': 'Frase clave',
    'gen.length': 'Longitud',
    'gen.words': 'Palabras',
    'gen.sep': 'Separador',
    'gen.cap': 'Mayúscula inicial',
    'gen.num': 'Incluir número',
    'gen.upper': 'Mayúsculas (A-Z)',
    'gen.lower': 'Minúsculas (a-z)',
    'gen.digits': 'Dígitos (0-9)',
    'gen.symbols': 'Símbolos (!@#…)',
    'gen.noAmbig': 'Evitar ambiguos (0, O, l, 1)',
    'gen.generate': 'Generar',
    'gen.copy': 'Copiar',
    'gen.regenerate': 'Regenerar',
    'str.0': 'Muy débil', 'str.1': 'Débil', 'str.2': 'Aceptable', 'str.3': 'Fuerte', 'str.4': 'Muy fuerte',
    'set.title': 'Ajustes',
    'set.autoLock': 'Bloqueo automático',
    'set.clipClear': 'Vaciar portapapeles',
    'set.inline': 'Mostrar autocompletado integrado en los campos',
    'set.autoTotp': 'Copiar código 2FA automáticamente al rellenar',
    'set.never': 'Nunca',
    'set.neverSites': 'Sitios donde nunca guardar',
    'set.neverNone': 'Ninguno',
    'set.shortcut': 'Atajo de autocompletado: Ctrl+Shift+L (⌘+Shift+L en Mac).',
    'int.title': 'Claves de API',
    'int.hint': 'Conecta scripts, servicios y asistentes de IA a las cajas fuertes que elijas, por línea de comandos, API REST o MCP.',
    'int.account': 'Cuenta',
    'int.loading': 'Cargando…',
    'int.unsupported': 'El servidor de esta cuenta todavía no admite claves de API.',
    'int.name': 'Nombre de la integración',
    'int.namePh': 'CI de producción',
    'int.vaults': 'Cajas fuertes a las que tendrá acceso',
    'int.shared': 'compartida',
    'int.rekey': 'Una caja personal elegida recibirá su propia clave de cifrado. Las apps de Sésamo sin actualizar podrán leerla, pero no modificarla.',
    'int.access': 'Permiso',
    'int.read': 'Solo lectura',
    'int.write': 'Lectura y escritura',
    'int.expiry': 'Caducidad',
    'int.days30': '30 días',
    'int.days90': '90 días',
    'int.days365': '1 año',
    'int.noExpiry': 'No caduca',
    'int.expiresOn': 'Caduca el {date}',
    'int.create': 'Crear clave',
    'int.creating': 'Creando…',
    'int.once': 'Cópiala antes de cerrar esta ventana: no se volverá a mostrar. Quien la tenga puede abrir las cajas elegidas.',
    'int.copy': 'Copiar clave',
    'int.use': 'Para usarla: sesamo login --url {url}',
    'int.list': 'Claves creadas',
    'int.none': 'Todavía no has creado ninguna.',
    'int.never': 'Sin usar',
    'int.lastUsed': 'Último uso: {date}',
    'int.revoke': 'Revocar',
    'int.confirm': '¿Seguro?',
    'int.revoked': 'Revocada',
    'int.expired': 'Caducada',
    'int.noAccess': 'caja sin acceso',
    'set.logout': 'Desvincular y cerrar sesión',
    'totp.invalid': 'Secreto no válido',
    'untitled': 'Sin título',
    'acct.all': 'Todas las cuentas ({n})',
    'acct.add': '+ Añadir cuenta…',
    'acct.connected': 'Cuentas conectadas',
    'acct.use': 'Usar',
    'acct.open': 'Desbloqueada',
    'acct.locked': 'Bloqueada',
    'acct.lockAll': 'Bloquear todas las cuentas',
  },
  en: {
    'login.sub': 'Zero knowledge: your data is encrypted on your device.',
    'login.email': 'Email',
    'login.master': 'Master password',
    'login.cta': 'Log in',
    'login.server': 'Server',
    'login.serverHint': 'Defaults to https://opensesamo.com.',
    'login.linkCode': 'Link with QR code or token',
    'login.linkCodePh': 'Paste pairing code or mpd_… token',
    'login.linkCta': 'Verify & link',
    'login.errUrl': 'Enter the server URL',
    'login.errCreds': 'Enter email and password',
    'login.errLogin': 'Login failed',
    'login.or': 'or',
    'login.continueWith': 'Continue with {name}',
    'login.ssoFailed': 'Could not sign in with {name}',
    'login.needsSetup': 'Your account has no master password yet. Create it in the web app, then try again.',
    'login.openWeb': 'Open Sésamo on the web',
    'unlock.cta': 'Unlock',
    'unlock.back': 'Use another account',
    'unlock.wrong': 'Wrong master password',
    'main.search': 'Search your vault…',
    'main.thisSite': 'This site',
    'main.all': 'All items',
    'main.allVaults': 'All vaults',
    'main.empty': 'No results',
    'main.new': 'New item',
    'main.generator': 'Generator',
    'main.web': 'Web',
    'main.settings': 'Settings',
    'main.refresh': 'Sync',
    'main.lock': 'Lock',
    'main.fill': 'Fill',
    'main.copyUser': 'Copy username',
    'main.copyPw': 'Copy password',
    'cat.all': 'All',
    'cat.login': 'Logins',
    'cat.card': 'Cards',
    'cat.note': 'Notes',
    'cat.identity': 'Identity',
    'cat.other': 'Other',
    'detail.back': 'Back',
    'detail.fill': 'Autofill on page',
    'detail.fillCard': 'Fill card on page',
    'detail.user': 'Username',
    'detail.password': 'Password',
    'detail.totp': '2FA code (TOTP)',
    'detail.web': 'Website',
    'detail.notes': 'Notes',
    'detail.tags': 'Tags',
    'detail.passkey': 'Passkey',
    'detail.attachments': 'Attachments',
    'detail.fav': 'Favorite',
    'detail.edit': 'Edit',
    'detail.delete': 'Delete',
    'detail.confirmDel': 'Delete “{title}”? This cannot be undone.',
    'card.holder': 'Cardholder',
    'card.number': 'Number',
    'card.exp': 'Expiry',
    'card.cvv': 'CVV',
    'card.brand': 'Brand',
    'card.pin': 'PIN',
    'id.fullname': 'Full name',
    'id.email': 'Email',
    'id.phone': 'Phone',
    'id.company': 'Company',
    'id.address': 'Address',
    'edit.newTitle': 'New item',
    'edit.editTitle': 'Edit item',
    'edit.vault': 'Vault',
    'edit.title': 'Title',
    'edit.tags': 'Tags (comma separated)',
    'edit.errTitle': 'Enter a title',
    'actions.copy': 'Copy',
    'actions.copied': 'Copied',
    'actions.copiedClear': 'Copied · clears in {s} s',
    'actions.show': 'Show',
    'actions.hide': 'Hide',
    'actions.open': 'Open',
    'actions.save': 'Save',
    'actions.cancel': 'Cancel',
    'actions.remove': 'Remove',
    'gen.title': 'Generator',
    'gen.modePw': 'Password',
    'gen.modePhrase': 'Passphrase',
    'gen.length': 'Length',
    'gen.words': 'Words',
    'gen.sep': 'Separator',
    'gen.cap': 'Capitalize',
    'gen.num': 'Include number',
    'gen.upper': 'Uppercase (A-Z)',
    'gen.lower': 'Lowercase (a-z)',
    'gen.digits': 'Digits (0-9)',
    'gen.symbols': 'Symbols (!@#…)',
    'gen.noAmbig': 'Exclude ambiguous (0, O, l, 1)',
    'gen.generate': 'Generate',
    'gen.copy': 'Copy',
    'gen.regenerate': 'Regenerate',
    'str.0': 'Very weak', 'str.1': 'Weak', 'str.2': 'Fair', 'str.3': 'Strong', 'str.4': 'Very strong',
    'set.title': 'Settings',
    'set.autoLock': 'Auto-lock',
    'set.clipClear': 'Clear clipboard',
    'set.inline': 'Show inline autofill inside fields',
    'set.autoTotp': 'Auto-copy 2FA code on fill',
    'set.never': 'Never',
    'set.neverSites': 'Never save on sites',
    'set.neverNone': 'None',
    'set.shortcut': 'Autofill shortcut: Ctrl+Shift+L (⌘+Shift+L on Mac).',
    'int.title': 'API keys',
    'int.hint': 'Connect scripts, services and AI assistants to the vaults you choose, from the command line, a REST API or MCP.',
    'int.account': 'Account',
    'int.loading': 'Loading…',
    'int.unsupported': "This account's server does not support API keys yet.",
    'int.name': 'Integration name',
    'int.namePh': 'Production CI',
    'int.vaults': 'Vaults it can open',
    'int.shared': 'shared',
    'int.rekey': 'A selected personal vault will get its own encryption key. Sésamo apps that are not up to date will be able to read it but not change it.',
    'int.access': 'Permission',
    'int.read': 'Read only',
    'int.write': 'Read and write',
    'int.expiry': 'Expires',
    'int.days30': '30 days',
    'int.days90': '90 days',
    'int.days365': '1 year',
    'int.noExpiry': 'Never expires',
    'int.expiresOn': 'Expires on {date}',
    'int.create': 'Create key',
    'int.creating': 'Creating…',
    'int.once': "Copy it before closing this window: it won't be shown again. Anyone who has it can open the selected vaults.",
    'int.copy': 'Copy key',
    'int.use': 'To use it: sesamo login --url {url}',
    'int.list': 'Your keys',
    'int.none': 'You have not created any yet.',
    'int.never': 'Never used',
    'int.lastUsed': 'Last used: {date}',
    'int.revoke': 'Revoke',
    'int.confirm': 'Sure?',
    'int.revoked': 'Revoked',
    'int.expired': 'Expired',
    'int.noAccess': 'vault without access',
    'set.logout': 'Unlink and sign out',
    'totp.invalid': 'Invalid secret',
    'untitled': 'Untitled',
    'acct.all': 'All accounts ({n})',
    'acct.add': '+ Add account…',
    'acct.connected': 'Connected accounts',
    'acct.use': 'Switch',
    'acct.open': 'Unlocked',
    'acct.locked': 'Locked',
    'acct.lockAll': 'Lock all accounts',
  },
};

const LOCALE = (navigator.language || 'es').toLowerCase().startsWith('en') ? 'en' : 'es';
const t = (key, vars) => {
  let s = STRINGS[LOCALE]?.[key] || STRINGS.es[key] || key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replace('{' + k + '}', v);
  return s;
};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-ph]').forEach(el => { el.placeholder = t(el.dataset.i18nPh); });
  document.querySelectorAll('[data-i18n-title]').forEach(el => { el.title = t(el.dataset.i18nTitle); });
}

let allItems = [];
let allVaults = [];
let lastStatus = null;
let currentTabUrl = '';
let currentCategory = 'all';
let currentVaultFilter = '';
let currentItem = null;
let editingItem = null;
let editType = 'login';
let genMode = 'password';
let currentSettings = { clipboardClearSeconds: 30 };
let totpTimer = null;

const send = msg => chrome.runtime.sendMessage(msg);

function showScreen(id) {
  stopTotp();
  document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
  $(id).classList.add('active');
}

let toastTimer = null;
function toast(msg) {
  const el = $('popup-toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2000);
}

function applySkin(theme) {
  document.documentElement.dataset.skin = theme === 'light' ? '' : 'orange';
}

// --- Account switcher ---
const ADD_ACCT_VALUE = '__add__';

function populateAccountSelect(selectEl, status) {
  if (!selectEl || !status) return;
  const accts = status.accounts || [];
  const multiSrv = !!status.hasMultipleServers;
  const openCount = accts.filter(a => a.unlocked).length;
  const opts = [];
  if (accts.length > 1 && openCount > 0) {
    opts.push(`<option value="${esc(status.allAccountsId)}">${esc(t('acct.all', { n: openCount }))}</option>`);
  }
  for (const a of accts) {
    const dot = a.unlocked ? '● ' : '🔒 ';
    const label = multiSrv ? `${a.email} · ${a.host}` : a.email;
    opts.push(`<option value="${esc(a.id)}">${dot}${esc(label)}</option>`);
  }
  opts.push(`<option value="${ADD_ACCT_VALUE}">${esc(t('acct.add'))}</option>`);
  selectEl.innerHTML = opts.join('');
  if (status.activeAccountId && [...selectEl.options].some(o => o.value === status.activeAccountId)) {
    selectEl.value = status.activeAccountId;
  } else if (accts.length) {
    selectEl.value = accts[0].id;
  }
}

async function onAccountSwitchChange(selectEl) {
  const val = selectEl.value;
  if (val === ADD_ACCT_VALUE) {
    // Restore previous selection visually and open login/add-account screen.
    if (lastStatus) populateAccountSelect(selectEl, lastStatus);
    openAddAccount();
    return;
  }
  await send({ type: 'switchAccount', accountId: val });
  currentVaultFilter = '';
  await routeFromStatus();
}

function openAddAccount() {
  $('login-error').textContent = '';
  $('setup-hint').style.display = 'none';
  $('login-back-bar').style.display = (lastStatus?.accounts?.length > 0) ? '' : 'none';
  showScreen('screen-login');
  refreshMode();
}

$('acct-switch').addEventListener('change', () => onAccountSwitchChange($('acct-switch')));
$('unlock-acct-switch').addEventListener('change', () => onAccountSwitchChange($('unlock-acct-switch')));
$('btn-login-back').addEventListener('click', () => routeFromStatus());

async function routeFromStatus() {
  const status = await send({ type: 'getStatus' });
  lastStatus = status;
  if (status?.settings) currentSettings = status.settings;
  if (status?.serverUrl) $('server-url').value = status.serverUrl;
  applySkin(status?.theme);
  populateAccountSelect($('acct-switch'), status);
  populateAccountSelect($('unlock-acct-switch'), status);

  if (status?.pendingEmail) {
    $('unlock-acct-bar').style.display = (status.accounts?.length > 0) ? '' : 'none';
    $('unlock-email').textContent = status.pendingEmail;
    $('unlock-error').textContent = '';
    $('unlock-password').value = '';
    showScreen('screen-unlock');
    $('unlock-password').focus();
  } else if (status?.loggedIn) {
    showScreen('screen-main');
    $('search-input').focus();
    await loadItems();
  } else if (status?.linked) {
    $('unlock-acct-bar').style.display = (status.accounts?.length > 0) ? '' : 'none';
    $('unlock-email').textContent = status.email || '';
    $('unlock-error').textContent = '';
    $('unlock-password').value = '';
    showScreen('screen-unlock');
    $('unlock-password').focus();
  } else {
    $('login-back-bar').style.display = 'none';
    showScreen('screen-login');
    await refreshMode();
  }
}

// --- Init ---
async function init() {
  applyI18n();
  $('version').textContent = 'v' + chrome.runtime.getManifest().version;
  await routeFromStatus();
  refreshMode();
}

async function refreshMode(force = false) {
  const mode = await send({ type: 'getMode', force });
  applySkin(mode?.theme);
  renderLoginOptions(mode);
  return mode;
}

function renderLoginOptions(mode) {
  const providers = mode?.providers || [];
  const passwordLogin = !mode || mode.passwordLogin !== false;
  $('login-loading').style.display = 'none';
  const btns = $('sso-buttons');
  btns.innerHTML = '';
  for (const p of providers) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-primary btn-block';
    b.textContent = t('login.continueWith', { name: p.name });
    b.addEventListener('click', () => ssoLogin(p));
    btns.appendChild(b);
  }
  $('srp-form').style.display = passwordLogin ? '' : 'none';
  $('login-sep').style.display = providers.length && passwordLogin ? '' : 'none';
  if (passwordLogin && !providers.length) $('login-email').focus();
}

async function ssoLogin(provider) {
  $('login-error').textContent = '';
  $('setup-hint').style.display = 'none';
  const res = await send({ type: 'ssoStart', provider: provider.id });
  if (!res || res.cancelled) return;
  if (res.error) { $('login-error').textContent = t('login.ssoFailed', { name: provider.name }); return; }
  if (res.needsSetup) { $('setup-hint').style.display = ''; return; }
  lastStatus = await send({ type: 'getStatus' });
  $('unlock-acct-bar').style.display = (lastStatus?.accounts?.length > 0) ? '' : 'none';
  if (lastStatus) populateAccountSelect($('unlock-acct-switch'), lastStatus);
  $('unlock-email').textContent = res.email;
  $('unlock-error').textContent = '';
  $('unlock-password').value = '';
  showScreen('screen-unlock');
  $('unlock-password').focus();
}

async function doUnlock() {
  const pw = $('unlock-password').value;
  if (!pw) return;
  const btn = $('btn-unlock');
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div>';
  $('unlock-error').textContent = '';
  try {
    const targetId = lastStatus?.pendingEmail ? undefined : (lastStatus?.activeAccountId !== lastStatus?.allAccountsId ? lastStatus?.activeAccountId : undefined);
    const res = await send({ type: 'unlock', password: pw, accountId: targetId });
    if (res?.ok) {
      $('unlock-password').value = '';
      await routeFromStatus();
    } else {
      $('unlock-error').textContent = res?.wrongPassword ? t('unlock.wrong') : (res?.error || t('login.errLogin'));
    }
  } finally {
    btn.disabled = false;
    btn.textContent = t('unlock.cta');
  }
}

$('btn-unlock').addEventListener('click', doUnlock);
$('unlock-password').addEventListener('keydown', e => { if (e.key === 'Enter') doUnlock(); });
$('btn-unlock-back').addEventListener('click', async () => {
  if (lastStatus?.pendingEmail) {
    await send({ type: 'cancelPendingSSO' });
  } else if (lastStatus?.activeAccountId && lastStatus.activeAccountId !== lastStatus.allAccountsId) {
    await send({ type: 'logout', accountId: lastStatus.activeAccountId });
  } else {
    await send({ type: 'logout' });
  }
  await routeFromStatus();
});
$('btn-open-web').addEventListener('click', () => send({ type: 'openWeb', path: '/app' }));
$('btn-open-vault').addEventListener('click', () => send({ type: 'openWeb', path: '/app' }));

$('server-url').addEventListener('change', async () => {
  const url = $('server-url').value.trim();
  if (!url) return;
  const r = await send({ type: 'setServerUrl', url });
  if (r?.serverUrl) $('server-url').value = r.serverUrl;
  await refreshMode(true);
});

$('btn-login').addEventListener('click', async () => {
  const url = $('server-url').value.trim();
  const email = $('login-email').value.trim();
  const pw = $('login-password').value;
  if (!url) { $('login-error').textContent = t('login.errUrl'); return; }
  if (!email || !pw) { $('login-error').textContent = t('login.errCreds'); return; }
  const btn = $('btn-login');
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div>';
  $('login-error').textContent = '';
  try {
    await send({ type: 'setServerUrl', url });
    const res = await send({ type: 'login', email, password: pw });
    if (res?.error) throw new Error(res.error);
    $('login-password').value = '';
    await routeFromStatus();
  } catch (e) {
    $('login-error').textContent = e.message || t('login.errLogin');
  } finally {
    btn.disabled = false;
    btn.textContent = t('login.cta');
  }
});
$('login-password').addEventListener('keydown', e => { if (e.key === 'Enter') $('btn-login').click(); });

$('btn-link-code').addEventListener('click', async () => {
  const code = $('link-code').value.trim();
  const password = $('link-password').value;
  if (!code || !password) { $('login-error').textContent = t('login.errCreds'); return; }
  const btn = $('btn-link-code');
  btn.disabled = true;
  $('login-error').textContent = '';
  try {
    const res = await send({ type: 'linkCode', code, password, serverUrl: $('server-url').value.trim() });
    if (res?.ok) {
      $('link-code').value = '';
      $('link-password').value = '';
      await routeFromStatus();
    } else if (res?.wrongPassword) {
      $('login-error').textContent = t('unlock.wrong');
    } else if (res?.needsSetup) {
      $('setup-hint').style.display = '';
    } else {
      $('login-error').textContent = res?.error || t('login.errLogin');
    }
  } finally { btn.disabled = false; }
});

// --- Lock & Settings ---
$('btn-lock').addEventListener('click', async () => {
  await send({ type: 'lock' });
  await routeFromStatus();
});

function renderSettingsAccounts(status) {
  const list = $('set-accounts-list');
  const accts = status?.accounts || [];
  list.innerHTML = accts.map(a => `
    <div class="acct-row">
      <span class="acct-dot ${a.unlocked ? 'open' : ''}"></span>
      <div class="acct-row-info">
        <div class="acct-row-email">${esc(a.email)}</div>
        <div class="acct-row-sub">${esc(a.host)} · ${esc(t(a.unlocked ? 'acct.open' : 'acct.locked'))}</div>
      </div>
      ${a.id !== status.activeAccountId ? `<button class="detail-copy-btn" data-use="${esc(a.id)}">${esc(t('acct.use'))}</button>` : ''}
      ${a.unlocked && accts.filter(x => x.unlocked).length > 1 ? `<button class="detail-copy-btn" data-lock="${esc(a.id)}">${esc(t('main.lock'))}</button>` : ''}
      <button class="detail-copy-btn" data-rm="${esc(a.id)}">${esc(t('actions.remove'))}</button>
    </div>
  `).join('');
  list.querySelectorAll('[data-use]').forEach(b => b.addEventListener('click', async () => {
    await send({ type: 'switchAccount', accountId: b.dataset.use });
    await routeFromStatus();
  }));
  list.querySelectorAll('[data-lock]').forEach(b => b.addEventListener('click', async () => {
    await send({ type: 'lock', accountId: b.dataset.lock });
    await openSettings();
  }));
  list.querySelectorAll('[data-rm]').forEach(b => b.addEventListener('click', async () => {
    await send({ type: 'logout', accountId: b.dataset.rm });
    const next = await send({ type: 'getStatus' });
    if (!next?.accounts?.length) await routeFromStatus();
    else await openSettings();
  }));
}

async function openSettings() {
  const status = await send({ type: 'getStatus' });
  lastStatus = status;
  currentSettings = status?.settings || currentSettings;
  renderSettingsAccounts(status);
  $('set-autolock').value = String(currentSettings.autoLockMinutes ?? 15);
  $('set-clipclear').value = String(currentSettings.clipboardClearSeconds ?? 30);
  $('set-inline').checked = currentSettings.inlineAutofill !== false;
  $('set-autototp').checked = currentSettings.autoCopyTotp !== false;
  renderNeverSaveList();
  showScreen('screen-settings');
}

$('btn-settings').addEventListener('click', openSettings);
$('btn-set-add-acct').addEventListener('click', openAddAccount);
$('btn-set-back').addEventListener('click', () => routeFromStatus());
$('btn-set-web').addEventListener('click', () => send({ type: 'openWeb', path: '/app' }));
$('btn-logout').addEventListener('click', async () => {
  const target = lastStatus?.activeAccountId !== lastStatus?.allAccountsId ? lastStatus?.activeAccountId : undefined;
  await send({ type: 'logout', accountId: target });
  await routeFromStatus();
});

// --- Integration keys (CLI, REST gateway, MCP) ---
$('btn-set-integrations').addEventListener('click', async () => {
  const open = (lastStatus?.accounts || []).filter(a => a.unlocked);
  if (!open.length) return toast(t('acct.locked'));
  const sel = $('int-account');
  sel.innerHTML = open.map(a => `<option value="${esc(a.id)}">${esc(a.email)} · ${esc(a.host)}</option>`).join('');
  if (open.some(a => a.id === lastStatus.activeAccountId)) sel.value = lastStatus.activeAccountId;
  $('int-account-wrap').style.display = open.length > 1 ? '' : 'none';
  showScreen('screen-integrations');
  await loadIntegrations();
});
$('int-account').addEventListener('change', loadIntegrations);
$('btn-int-back').addEventListener('click', () => {
  $('int-result').innerHTML = ''; // the key is shown once
  openSettings();
});

const intChecked = () => [...document.querySelectorAll('#int-vaults input:checked')];
function updateIntForm() {
  const checked = intChecked();
  $('btn-int-create').disabled = !checked.length || !$('int-name').value.trim();
  $('int-rekey').style.display = checked.some(c => c.dataset.rekey) ? '' : 'none';
}
$('int-name').addEventListener('input', updateIntForm);
$('int-vaults').addEventListener('change', updateIntForm);

async function loadIntegrations() {
  const accountId = $('int-account').value;
  $('int-form').style.display = 'none';
  $('int-list-title').style.display = 'none';
  $('int-result').innerHTML = '';
  $('int-list').innerHTML = '';
  $('int-status').textContent = t('int.loading');
  const r = await send({ type: 'integrationList', accountId });
  if ($('int-account').value !== accountId) return;
  $('int-status').textContent = r?.unsupported ? t('int.unsupported') : (r?.error || '');
  if (!r?.keys) return;
  $('int-form').style.display = '';
  $('int-vaults').innerHTML = r.vaults.map(v => `
    <label><input type="checkbox" value="${esc(v.id)}"${v.needsRekey ? ' data-rekey="1"' : ''}> <span>${esc(v.name)}${v.shared ? ` · ${esc(t('int.shared'))}` : ''}</span></label>`).join('');
  updateIntForm();
  renderIntegrations(r, accountId);
}

function renderIntegrations({ keys, vaults }, accountId) {
  const day = s => new Date(s).toLocaleDateString(LOCALE);
  const names = Object.fromEntries(vaults.map(v => [v.id, v.name]));
  $('int-list-title').style.display = '';
  $('int-list').innerHTML = keys.map(k => {
    const st = keyStatus(k);
    const meta = [
      st === 'active' ? '' : t(`int.${st}`),
      t(k.access === 'write' ? 'int.write' : 'int.read'),
      k.last_used_at ? t('int.lastUsed', { date: day(k.last_used_at) }) : t('int.never'),
      st !== 'active' ? '' : k.expires_at ? t('int.expiresOn', { date: day(k.expires_at) }) : t('int.noExpiry'),
    ].filter(Boolean).join(' · ');
    return `<div class="acct-row${st === 'active' ? '' : ' int-row-off'}">
      <div class="acct-row-info">
        <div class="acct-row-email">${esc(k.name)}</div>
        <div class="acct-row-sub">${esc(k.vault_ids.map(id => names[id] || t('int.noAccess')).join(', '))}</div>
        <div class="acct-row-sub">${esc(meta)}</div>
      </div>
      ${st === 'revoked' ? '' : `<button class="detail-copy-btn" data-int="${esc(k.id)}">${esc(t('int.revoke'))}</button>`}
    </div>`;
  }).join('') || `<p class="hint">${esc(t('int.none'))}</p>`;
  $('int-list').querySelectorAll('[data-int]').forEach(b => b.addEventListener('click', async () => {
    if (!b.dataset.armed) { b.dataset.armed = '1'; b.textContent = t('int.confirm'); return; }
    const r = await send({ type: 'integrationRevoke', accountId, id: b.dataset.int });
    toast(r?.error || t('int.revoked'));
    await loadIntegrations();
  }));
}

$('int-form').addEventListener('submit', async e => {
  e.preventDefault();
  const accountId = $('int-account').value;
  const btn = $('btn-int-create');
  btn.disabled = true;
  btn.textContent = t('int.creating');
  const r = await send({
    type: 'integrationCreate', accountId,
    name: $('int-name').value.trim(), access: $('int-access').value,
    expiresAt: expiryFromDays($('int-expiry').value), vaultIds: intChecked().map(c => c.value),
  });
  btn.textContent = t('int.create');
  if (!r?.token) toast(r?.error || 'Error');
  else $('int-name').value = '';
  await loadIntegrations();
  if (!r?.token) return;
  const server = lastStatus.accounts.find(a => a.id === accountId)?.serverUrl || '';
  $('int-form').style.display = 'none';
  $('int-result').innerHTML = `
    <textarea class="int-token" id="int-token" rows="3" readonly spellcheck="false">${esc(r.token)}</textarea>
    <button class="btn btn-primary btn-block" id="btn-int-copy" style="margin-top:8px">${esc(t('int.copy'))}</button>
    <p class="hint">${esc(t('int.once'))}</p>
    <p class="hint mono">${esc(t('int.use', { url: server }))}</p>`;
  $('btn-int-copy').addEventListener('click', () => copySecret(r.token, true));
});

async function patchSetting(patch) {
  const r = await send({ type: 'updateSettings', patch });
  if (r?.settings) currentSettings = r.settings;
}
$('set-autolock').addEventListener('change', e => patchSetting({ autoLockMinutes: parseInt(e.target.value, 10) }));
$('set-clipclear').addEventListener('change', e => patchSetting({ clipboardClearSeconds: parseInt(e.target.value, 10) }));
$('set-inline').addEventListener('change', e => patchSetting({ inlineAutofill: e.target.checked }));
$('set-autototp').addEventListener('change', e => patchSetting({ autoCopyTotp: e.target.checked }));

function renderNeverSaveList() {
  const list = $('set-never-list');
  const domains = currentSettings.neverSaveDomains || [];
  if (!domains.length) {
    list.innerHTML = `<p class="hint">${esc(t('set.neverNone'))}</p>`;
    return;
  }
  list.innerHTML = domains.map(d => `
    <div class="never-row">
      <span>${esc(d)}</span>
      <button type="button" class="detail-copy-btn" data-dom="${esc(d)}">${esc(t('actions.remove'))}</button>
    </div>
  `).join('');
  list.querySelectorAll('[data-dom]').forEach(b => {
    b.addEventListener('click', async () => {
      const next = (currentSettings.neverSaveDomains || []).filter(x => x !== b.dataset.dom);
      await patchSetting({ neverSaveDomains: next });
      renderNeverSaveList();
    });
  });
}

// --- Load & render items ---
async function loadItems() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabUrl = tab?.url || '';
  const [itemsResp, vaultsResp] = await Promise.all([send({ type: 'getAllItems' }), send({ type: 'getVaults' })]);
  allItems = itemsResp?.items || [];
  allVaults = vaultsResp?.vaults || [];
  renderVaultFilter();
  renderItems();
}

function renderVaultFilter() {
  const sel = $('vault-filter');
  if (allVaults.length <= 1) { sel.style.display = 'none'; currentVaultFilter = ''; return; }
  sel.style.display = '';
  sel.innerHTML = `<option value="">${esc(t('main.allVaults'))}</option>` +
    allVaults.map(v => `<option value="${esc(v.id)}">${esc(v.name)}</option>`).join('');
  sel.value = currentVaultFilter;
}
$('vault-filter').addEventListener('change', e => { currentVaultFilter = e.target.value; renderItems(); });
$('search-input').addEventListener('input', renderItems);
$('filter-bar').addEventListener('click', e => {
  const chip = e.target.closest('.chip');
  if (!chip) return;
  currentCategory = chip.dataset.cat;
  document.querySelectorAll('#filter-bar .chip').forEach(c => c.classList.toggle('active', c === chip));
  renderItems();
});

function itemType(d) {
  const tp = d?.type || 'login';
  // The other types (API key, SSH key, wifi...) keep everything in custom fields.
  return ['login', 'card', 'note', 'identity'].includes(tp) ? tp : 'other';
}

function itemSubtitle(d) {
  const tp = itemType(d);
  if (tp === 'card') {
    const last4 = (d.card_number || '').replace(/\D/g, '').slice(-4);
    return [d.card_brand || '', last4 ? `•••• ${last4}` : '', d.card_holder || ''].filter(Boolean).join(' · ');
  }
  if (tp === 'identity') return d.id_fullname || d.id_email || d.id_company || '';
  if (tp === 'note') return (d.notes || '').split('\n')[0].slice(0, 50);
  return d.username || d.url || '';
}

function renderItems() {
  const q = ($('search-input').value || '').trim().toLowerCase();
  const base = allItems.filter(it => {
    if (currentVaultFilter && it.vaultId !== currentVaultFilter) return false;
    const tp = itemType(it.data);
    if (currentCategory === 'fav' && !it.data?.favorite) return false;
    if (['login', 'card', 'note', 'identity'].includes(currentCategory) && tp !== currentCategory) return false;
    if (!q) return true;
    const d = it.data || {};
    return (d.title || '').toLowerCase().includes(q) ||
      (d.username || '').toLowerCase().includes(q) ||
      (d.url || '').toLowerCase().includes(q) ||
      (d.card_holder || '').toLowerCase().includes(q) ||
      (d.id_fullname || '').toLowerCase().includes(q) ||
      (d.notes || '').toLowerCase().includes(q) ||
      (d.tags || []).some(tg => tg.toLowerCase().includes(q));
  });

  const siteItems = (currentTabUrl && (currentCategory === 'all' || currentCategory === 'login' || currentCategory === 'fav'))
    ? base.filter(it => itemType(it.data) === 'login' && it.data?.url && domainsMatchItem(currentTabUrl, it.data.url))
    : [];
  const siteSet = new Set(siteItems);
  const rest = base.filter(it => !siteSet.has(it));

  const cs = $('current-site-section');
  const as = $('all-items-section');
  const empty = $('empty-state');

  if (!siteItems.length && !rest.length) {
    cs.innerHTML = ''; as.innerHTML = ''; empty.style.display = 'flex';
    return;
  }
  empty.style.display = 'none';
  cs.innerHTML = siteItems.length
    ? `<div class="section-label">${esc(t('main.thisSite'))}</div>${siteItems.map(i => rowHtml(i, true)).join('')}`
    : '';
  as.innerHTML = rest.length
    ? `<div class="section-label">${esc(t('main.all'))}</div>${rest.map(i => rowHtml(i, false)).join('')}`
    : '';

  document.querySelectorAll('.item-row').forEach(row => {
    const it = allItems.find(x => x.itemId === row.dataset.id);
    if (!it) return;
    row.addEventListener('click', () => showDetail(it));
  });
  document.querySelectorAll('.item-fill-btn').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      const it = allItems.find(x => x.itemId === btn.dataset.id);
      if (it) fillItem(it);
    });
  });
  document.querySelectorAll('[data-copy-kind]').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      const it = allItems.find(x => x.itemId === btn.dataset.id);
      if (!it) return;
      if (btn.dataset.copyKind === 'pw') {
        copySecret(it.data.password, true);
        send({ type: 'audit', accountId: it.accountId, action: 'item.secret_copied', extra: { vault_id: it.vaultId, item_id: it.itemId, field: 'password' } });
      } else {
        copySecret(it.data.username, false);
      }
    });
  });
}

function rowHtml(it, isSite) {
  const d = it.data || {};
  const tp = itemType(d);
  const emoji = (d.icon || '').trim();
  const typeGlyph = tp === 'card' ? '💳' : tp === 'note' ? '📝' : tp === 'identity' ? '🪪' : null;
  const avatar = emoji
    ? `<div class="item-icon emoji">${esc(emoji)}</div>`
    : (typeGlyph ? `<div class="item-icon emoji">${typeGlyph}</div>` : `<div class="item-icon">${esc((d.title || '?')[0].toUpperCase())}</div>`);
  const hasTotp = !!extractTotpConfig(d);
  const canFill = tp === 'login' || tp === 'card';
  const showAcct = lastStatus?.activeAccountId === lastStatus?.allAccountsId && it.accountEmail;
  const sub = [itemSubtitle(d), showAcct ? it.accountEmail : ''].filter(Boolean).join(' · ');
  return `
    <div class="item-row" data-id="${esc(it.itemId)}">
      ${avatar}
      <div class="item-info">
        <div class="item-title">
          ${d.favorite ? '<span class="item-star">★</span>' : ''}
          <span class="t">${esc(d.title || t('untitled'))}</span>
          ${hasTotp ? '<span class="badge-2fa">2FA</span>' : ''}
        </div>
        <div class="item-user">${esc(sub)}</div>
      </div>
      <div class="item-actions">
        ${tp === 'login' && d.username ? `<button class="item-quick-btn" data-id="${esc(it.itemId)}" data-copy-kind="user" title="${esc(t('main.copyUser'))}">@</button>` : ''}
        ${tp === 'login' && d.password ? `<button class="item-quick-btn" data-id="${esc(it.itemId)}" data-copy-kind="pw" title="${esc(t('main.copyPw'))}">••</button>` : ''}
        ${canFill ? `<button class="item-fill-btn" data-id="${esc(it.itemId)}"${isSite ? '' : ''}>${esc(t('main.fill'))}</button>` : ''}
      </div>
    </div>
  `;
}

async function fillItem(it) {
  const tp = itemType(it.data);
  if (tp === 'card') {
    await send({ type: 'fillCard', card: it.data });
  } else {
    await send({ type: 'fillCredentials', itemId: it.itemId, accountId: it.accountId, username: it.data.username || '', password: it.data.password || '' });
  }
  window.close();
}

// --- Detail ---
function showDetail(it) {
  currentItem = it;
  const d = it.data || {};
  const tp = itemType(d);
  $('detail-title').textContent = d.title || t('untitled');
  const favBtn = $('btn-detail-fav');
  favBtn.textContent = d.favorite ? '★' : '☆';
  favBtn.classList.toggle('fav-on', !!d.favorite);

  const body = $('detail-body');
  body.innerHTML = '';

  const meta = document.createElement('div');
  meta.className = 'detail-meta';
  const showAcct = (lastStatus?.accounts?.length || 0) > 1 && it.accountEmail;
  meta.innerHTML = `<span class="meta-pill">${esc(t('cat.' + tp))}</span>` +
    (it.vaultName ? `<span class="meta-pill">${esc(it.vaultName)}</span>` : '') +
    (showAcct ? `<span class="meta-pill">${esc(it.accountEmail)}</span>` : '');
  body.appendChild(meta);

  if (tp === 'card') {
    const last4 = (d.card_number || '').replace(/\D/g, '').slice(-4) || '••••';
    const vis = document.createElement('div');
    vis.className = 'card-visual';
    vis.innerHTML = `
      <div class="card-visual-brand">${esc(d.card_brand || 'CARD')}</div>
      <div class="card-visual-num">•••• •••• •••• ${esc(last4)}</div>
      <div class="card-visual-foot"><span>${esc(d.card_holder || '')}</span><span>${esc(d.card_exp || '')}</span></div>
    `;
    body.appendChild(vis);
    if (d.card_holder) body.appendChild(detailRow(t('card.holder'), d.card_holder, { copy: d.card_holder }));
    if (d.card_number) body.appendChild(secretRow(t('card.number'), d.card_number, 'card_number', it));
    if (d.card_exp) body.appendChild(detailRow(t('card.exp'), d.card_exp, { copy: d.card_exp, mono: true }));
    if (d.card_cvv) body.appendChild(secretRow(t('card.cvv'), d.card_cvv, 'card_cvv', it));
    if (d.card_pin) body.appendChild(secretRow(t('card.pin'), d.card_pin, 'card_pin', it));
  } else if (tp === 'identity') {
    if (d.id_fullname) body.appendChild(detailRow(t('id.fullname'), d.id_fullname, { copy: d.id_fullname }));
    if (d.id_email) body.appendChild(detailRow(t('id.email'), d.id_email, { copy: d.id_email }));
    if (d.id_phone) body.appendChild(detailRow(t('id.phone'), d.id_phone, { copy: d.id_phone }));
    if (d.id_company) body.appendChild(detailRow(t('id.company'), d.id_company, { copy: d.id_company }));
    if (d.id_address) body.appendChild(detailRow(t('id.address'), d.id_address, { copy: d.id_address }));
  } else {
    if (d.username) body.appendChild(detailRow(t('detail.user'), d.username, { copy: d.username }));
    if (d.password) body.appendChild(secretRow(t('detail.password'), d.password, 'password', it, true));
    const totp = extractTotpConfig(d);
    if (totp) body.appendChild(totpRow());
    if (d.url) body.appendChild(detailRow(t('detail.web'), d.url, { copy: d.url, openUrl: d.url }));
  }

  if (d.passkey?.rpId) {
    body.appendChild(detailRow(t('detail.passkey'), `${d.passkey.rpId}${d.passkey.userName ? ' · ' + d.passkey.userName : ''}`));
  }
  for (const cf of d.customFields || []) {
    if (cf.hidden) body.appendChild(secretRow(cf.label || 'Campo', cf.value || '', 'custom', it));
    else body.appendChild(detailRow(cf.label || 'Campo', cf.value || '', { copy: cf.value || '' }));
  }
  if (d.notes) body.appendChild(detailRow(t('detail.notes'), d.notes, { copy: d.notes }));
  if ((d.tags || []).length) body.appendChild(detailRow(t('detail.tags'), d.tags.map(x => '#' + x).join('  ')));
  if ((d.attachments || []).length) {
    body.appendChild(detailRow(t('detail.attachments'), d.attachments.map(a => `${a.name} (${a.size} B)`).join('\n')));
  }

  const footer = $('detail-footer');
  const fillBtn = $('btn-detail-fill');
  if (tp === 'login' || tp === 'card') {
    footer.style.display = '';
    fillBtn.textContent = tp === 'card' ? t('detail.fillCard') : t('detail.fill');
    fillBtn.onclick = () => fillItem(it);
  } else {
    footer.style.display = 'none';
  }

  showScreen('screen-detail');
  const totpCfg = extractTotpConfig(d);
  if (tp === 'login' && totpCfg) startTotp(totpCfg);
}

$('btn-detail-back').addEventListener('click', () => showScreen('screen-main'));
$('btn-detail-fav').addEventListener('click', async () => {
  if (!currentItem) return;
  const next = !currentItem.data.favorite;
  const r = await send({ type: 'updateItem', itemId: currentItem.itemId, accountId: currentItem.accountId, data: { favorite: next } });
  if (r?.ok) {
    currentItem = r.item;
    await loadItems();
    showDetail(currentItem);
  }
});
$('btn-detail-edit').addEventListener('click', () => { if (currentItem) openEditor(currentItem); });
$('btn-detail-del').addEventListener('click', async () => {
  if (!currentItem) return;
  if (!confirm(t('detail.confirmDel', { title: currentItem.data.title || t('untitled') }))) return;
  const r = await send({ type: 'deleteItem', itemId: currentItem.itemId, accountId: currentItem.accountId });
  if (r?.ok) {
    currentItem = null;
    await loadItems();
    showScreen('screen-main');
  }
});

function detailRow(label, value, { copy = null, mono = false, openUrl = null } = {}) {
  const row = document.createElement('div');
  row.className = 'detail-row';
  row.innerHTML = `<div class="detail-label">${esc(label)}</div><div class="detail-value-wrap"><div class="detail-value${mono ? ' mono' : ''}"></div></div>`;
  const wrap = row.querySelector('.detail-value-wrap');
  wrap.querySelector('.detail-value').textContent = value;
  if (openUrl) {
    const b = document.createElement('button');
    b.className = 'detail-copy-btn';
    b.textContent = t('actions.open');
    b.addEventListener('click', () => {
      const target = /^https?:\/\//i.test(openUrl) ? openUrl : 'https://' + openUrl;
      chrome.tabs.create({ url: target });
    });
    wrap.appendChild(b);
  }
  if (copy !== null) {
    const b = document.createElement('button');
    b.className = 'detail-copy-btn';
    b.textContent = t('actions.copy');
    b.addEventListener('click', () => copySecret(copy, false));
    wrap.appendChild(b);
  }
  return row;
}

function secretRow(label, value, fieldName, it, showStrength = false) {
  const row = document.createElement('div');
  row.className = 'detail-row';
  row.innerHTML = `<div class="detail-label">${esc(label)}</div><div class="detail-value-wrap"><div class="detail-value mono">••••••••••</div></div>`;
  const wrap = row.querySelector('.detail-value-wrap');
  const v = wrap.querySelector('.detail-value');
  let revealed = false;
  const rev = document.createElement('button');
  rev.className = 'detail-copy-btn';
  rev.textContent = t('actions.show');
  rev.addEventListener('click', () => {
    revealed = !revealed;
    v.textContent = revealed ? value : '••••••••••';
    rev.textContent = revealed ? t('actions.hide') : t('actions.show');
    if (revealed) send({ type: 'audit', accountId: it.accountId, action: 'item.secret_viewed', extra: { vault_id: it.vaultId, item_id: it.itemId, field: fieldName } });
  });
  const cp = document.createElement('button');
  cp.className = 'detail-copy-btn';
  cp.textContent = t('actions.copy');
  cp.addEventListener('click', () => {
    copySecret(value, true);
    send({ type: 'audit', accountId: it.accountId, action: 'item.secret_copied', extra: { vault_id: it.vaultId, item_id: it.itemId, field: fieldName } });
  });
  wrap.append(rev, cp);
  if (showStrength) {
    const st = passwordStrength(value);
    const track = document.createElement('div');
    track.className = 'strength-track';
    const fill = document.createElement('div');
    fill.className = 'strength-fill';
    applyStrengthStyle(fill, st.score);
    track.appendChild(fill);
    row.appendChild(track);
  }
  return row;
}

function totpRow() {
  const row = document.createElement('div');
  row.className = 'detail-row';
  row.innerHTML = `
    <div class="detail-label">${esc(t('detail.totp'))}</div>
    <div class="detail-value-wrap">
      <div class="detail-value mono totp-code" id="totp-code">––– –––</div>
      <span class="totp-countdown" id="totp-countdown"></span>
      <button class="detail-copy-btn" id="totp-copy">${esc(t('actions.copy'))}</button>
    </div>
  `;
  row.querySelector('#totp-copy').addEventListener('click', () => {
    const raw = $('totp-code')?.dataset.raw;
    if (raw) copySecret(raw, true);
  });
  return row;
}

function stopTotp() { if (totpTimer) { clearInterval(totpTimer); totpTimer = null; } }
async function startTotp(cfg) {
  const tick = async () => {
    const codeEl = $('totp-code');
    const cdEl = $('totp-countdown');
    if (!codeEl) return;
    try {
      const { code, remaining } = await generateTOTP(cfg.secret, { period: cfg.period, digits: cfg.digits });
      codeEl.dataset.raw = code;
      codeEl.textContent = code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code;
      if (cdEl) { cdEl.textContent = remaining + 's'; cdEl.classList.toggle('totp-low', remaining <= 5); }
    } catch { codeEl.textContent = t('totp.invalid'); }
  };
  await tick();
  totpTimer = setInterval(tick, 1000);
}

// --- Editor (create / edit) ---
$('btn-new-item').addEventListener('click', () => openEditor(null));
$('btn-edit-back').addEventListener('click', () => showScreen(editingItem ? 'screen-detail' : 'screen-main'));
$('btn-edit-cancel').addEventListener('click', () => showScreen(editingItem ? 'screen-detail' : 'screen-main'));

function setEditType(tp) {
  editType = tp;
  document.querySelectorAll('#edit-type-tabs .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.type === tp));
  $('edit-fields-login').style.display = tp === 'login' ? '' : 'none';
  $('edit-fields-card').style.display = tp === 'card' ? '' : 'none';
  $('edit-fields-identity').style.display = tp === 'identity' ? '' : 'none';
}
$('edit-type-tabs').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn');
  if (b) setEditType(b.dataset.type);
});

function openEditor(it) {
  editingItem = it;
  const d = it?.data || {};
  $('edit-heading').textContent = t(it ? 'edit.editTitle' : 'edit.newTitle');
  $('edit-error').textContent = '';

  const vsel = $('edit-vault');
  const multiAcct = (lastStatus?.accounts?.length || 0) > 1;
  vsel.innerHTML = allVaults.map(v => `<option value="${esc(v.id)}">${esc(v.name)}${multiAcct && v.accountEmail ? ' · ' + esc(v.accountEmail) : ''}</option>`).join('');
  vsel.value = it?.vaultId || (allVaults.find(v => !v.team_id) || allVaults[0])?.id || '';
  vsel.disabled = !!it;

  setEditType(it ? itemType(d) : 'login');
  $('edit-title').value = d.title || '';
  $('edit-username').value = d.username || '';
  $('edit-password').value = d.password || '';
  $('edit-url').value = d.url || (!it && /^https?:\/\//.test(currentTabUrl) ? (() => { try { return new URL(currentTabUrl).origin; } catch { return ''; } })() : '');
  $('edit-totp').value = d.totp_secret || '';
  $('edit-card-holder').value = d.card_holder || '';
  $('edit-card-number').value = d.card_number || '';
  $('edit-card-exp').value = d.card_exp || '';
  $('edit-card-cvv').value = d.card_cvv || '';
  $('edit-card-brand').value = d.card_brand || '';
  $('edit-card-pin').value = d.card_pin || '';
  $('edit-id-fullname').value = d.id_fullname || '';
  $('edit-id-email').value = d.id_email || '';
  $('edit-id-phone').value = d.id_phone || '';
  $('edit-id-company').value = d.id_company || '';
  $('edit-id-address').value = d.id_address || '';
  $('edit-notes').value = d.notes || '';
  $('edit-tags').value = (d.tags || []).join(', ');
  $('edit-fav').checked = !!d.favorite;
  applyStrengthStyle($('edit-pw-bar'), passwordStrength($('edit-password').value).score);
  showScreen('screen-edit');
  $('edit-title').focus();
}

$('edit-password').addEventListener('input', e => applyStrengthStyle($('edit-pw-bar'), passwordStrength(e.target.value).score));
$('btn-edit-gen').addEventListener('click', () => {
  const pw = generatePassword({ length: 20 });
  $('edit-password').value = pw;
  applyStrengthStyle($('edit-pw-bar'), passwordStrength(pw).score);
});

$('btn-edit-save').addEventListener('click', async () => {
  const title = $('edit-title').value.trim();
  if (!title) { $('edit-error').textContent = t('edit.errTitle'); return; }
  const tags = $('edit-tags').value.split(',').map(s => s.trim()).filter(Boolean);
  const data = {
    ...(editingItem?.data || {}),
    type: editType === 'other' ? editingItem.data.type : editType,
    title,
    favorite: $('edit-fav').checked,
    notes: $('edit-notes').value,
    tags,
  };
  if (editType === 'login') {
    data.username = $('edit-username').value.trim();
    data.password = $('edit-password').value;
    data.url = $('edit-url').value.trim();
    data.totp_secret = $('edit-totp').value.trim();
  } else if (editType === 'card') {
    data.card_holder = $('edit-card-holder').value.trim();
    data.card_number = $('edit-card-number').value.trim();
    data.card_exp = $('edit-card-exp').value.trim();
    data.card_cvv = $('edit-card-cvv').value.trim();
    data.card_brand = $('edit-card-brand').value.trim();
    data.card_pin = $('edit-card-pin').value.trim();
  } else if (editType === 'identity') {
    data.id_fullname = $('edit-id-fullname').value.trim();
    data.id_email = $('edit-id-email').value.trim();
    data.id_phone = $('edit-id-phone').value.trim();
    data.id_company = $('edit-id-company').value.trim();
    data.id_address = $('edit-id-address').value.trim();
  }
  const btn = $('btn-edit-save');
  btn.disabled = true;
  try {
    const r = editingItem
      ? await send({ type: 'updateItem', itemId: editingItem.itemId, accountId: editingItem.accountId, data })
      : await send({ type: 'createItem', vaultId: $('edit-vault').value, data });
    if (r?.error) { $('edit-error').textContent = r.error; return; }
    await loadItems();
    const saved = allItems.find(x => x.itemId === r.item?.itemId) || r.item;
    if (saved) showDetail(saved);
    else showScreen('screen-main');
  } finally { btn.disabled = false; }
});

// --- Generator ---
const STR_COLORS = ['#dc2626', '#f59e0b', '#eab308', '#84cc16', '#228722'];
function applyStrengthStyle(el, score) {
  el.style.width = ((score + 1) * 20) + '%';
  el.style.background = STR_COLORS[score] || STR_COLORS[0];
}

function renderColoredPassword(pw) {
  const out = $('gen-output');
  out.innerHTML = [...pw].map(ch => {
    if (/[0-9]/.test(ch)) return `<span class="ch-d">${esc(ch)}</span>`;
    if (/[^a-zA-Z0-9\s]/.test(ch)) return `<span class="ch-s">${esc(ch)}</span>`;
    return esc(ch);
  }).join('');
  out.dataset.raw = pw;
  const st = passwordStrength(pw);
  applyStrengthStyle($('gen-str-bar'), st.score);
  $('gen-str-label').textContent = `${t('str.' + st.score)} · ${st.bits} bits`;
}

function regenerate() {
  const pw = genMode === 'passphrase'
    ? generatePassphrase({
        words: parseInt($('gen-words').value, 10),
        separator: $('gen-sep').value,
        capitalize: $('gen-cap').checked,
        number: $('gen-num').checked,
      })
    : generatePassword({
        length: parseInt($('gen-length').value, 10),
        upper: $('gen-upper').checked,
        lower: $('gen-lower').checked,
        digits: $('gen-digits').checked,
        symbols: $('gen-symbols').checked,
        excludeAmbiguous: $('gen-no-ambig').checked,
      });
  renderColoredPassword(pw);
}

$('gen-mode-tabs').addEventListener('click', e => {
  const b = e.target.closest('.seg-btn');
  if (!b) return;
  genMode = b.dataset.mode;
  document.querySelectorAll('#gen-mode-tabs .seg-btn').forEach(x => x.classList.toggle('active', x === b));
  $('gen-opts-pw').style.display = genMode === 'password' ? '' : 'none';
  $('gen-opts-phrase').style.display = genMode === 'passphrase' ? '' : 'none';
  regenerate();
});
$('btn-generate').addEventListener('click', () => { showScreen('screen-generator'); regenerate(); });
$('btn-gen-back').addEventListener('click', () => showScreen('screen-main'));
$('btn-gen-generate').addEventListener('click', regenerate);
$('btn-gen-refresh').addEventListener('click', regenerate);
$('btn-gen-copy').addEventListener('click', () => copySecret($('gen-output').dataset.raw || '', true));
$('gen-length').addEventListener('input', () => { $('gen-len-value').textContent = $('gen-length').value; regenerate(); });
$('gen-words').addEventListener('input', () => { $('gen-words-value').textContent = $('gen-words').value; regenerate(); });
$('gen-sep').addEventListener('change', regenerate);
$('gen-cap').addEventListener('change', regenerate);
$('gen-num').addEventListener('change', regenerate);
$('gen-no-ambig').addEventListener('change', regenerate);
['gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols'].forEach(id => {
  $(id).addEventListener('change', () => {
    if (!$('gen-upper').checked && !$('gen-lower').checked && !$('gen-digits').checked && !$('gen-symbols').checked) {
      $('gen-lower').checked = true;
    }
    regenerate();
  });
});

// --- Refresh ---
$('btn-refresh').addEventListener('click', async () => {
  const btn = $('btn-refresh');
  btn.disabled = true; btn.style.opacity = '0.5';
  try {
    await send({ type: 'refreshItems' });
    await loadItems();
  } finally { btn.disabled = false; btn.style.opacity = ''; }
});

// --- Clipboard ---
async function copySecret(text, sensitive) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    const secs = currentSettings.clipboardClearSeconds ?? 30;
    if (sensitive && secs > 0) {
      setTimeout(() => {
        navigator.clipboard?.readText?.().then(cur => {
          if (cur === text) navigator.clipboard.writeText('').catch(() => {});
        }).catch(() => {});
      }, secs * 1000);
    }
    toast(t('actions.copied'));
  } catch {}
}

init();
