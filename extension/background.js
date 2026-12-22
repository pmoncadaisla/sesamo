// ============================================================
// Sésamo — Chrome Extension Background Service Worker (MV3)
// Multi-account, zero-knowledge.
//
//  - Multiple accounts stay linked AND unlocked simultaneously.
//  - Master password is NEVER stored anywhere.
//  - Derived AES keys & RSA private keys live ONLY in RAM +
//    chrome.storage.session (memory-only, wiped on lock/close).
//  - chrome.storage.local stores `accounts` (revocable `mpd_...`
//    device tokens + email + encryptedPrivateKey) and `vaultCaches`
//    (ciphertext-only). Legacy single-account data is migrated on load.
//  - Content scripts NEVER pick the origin/URL: all matching, secret
//    retrieval, save staging and WebAuthn use `sender.url`/`sender.origin`.
// ============================================================

import { domainsMatch, domainsMatchItem, registrableDomain, sameServerOrigin } from './domain.js';
import { generatePassword, generatePassphrase } from './generator.js';
import { usesOwnKey, createIntegrationKey } from './integration-key.js';
import { extractTotpConfig, generateTOTP } from './totp.js';
import {
  ALG_ES256, FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT,
  b64urlEncode, coseEc2Key, buildAuthData,
  buildAttestedCredentialData, buildAttestationObject, rpIdValidFor,
  sha256, generatePasskeyKeypair, spkiFromPrivateJwk, signAssertion,
  randomCredentialId,
} from './webauthn.js';

// --- BLAKE2b-256 (for SRP-6a) ---
const BLAKE2B_IV = [
  0xF3BCC908n, 0x6A09E667n, 0x84CAA73Bn, 0xBB67AE85n,
  0xFE94F82Bn, 0x3C6EF372n, 0x5F1D36F1n, 0xA54FF53An,
  0xADE682D1n, 0x510E527Fn, 0x2B3E6C1Fn, 0x9B05688Cn,
  0xFB41BD6Bn, 0x1F83D9ABn, 0x137E2179n, 0x5BE0CD19n,
];
const SIGMA = [
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
  [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
  [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
];
const MASK64 = (1n << 64n) - 1n;
function LOAD64(buf, o) {
  let lo = 0n; for (let i = 7; i >= 4; i--) lo = (lo << 8n) | BigInt(buf[o+i]);
  let hi = 0n; for (let i = 3; i >= 0; i--) hi = (hi << 8n) | BigInt(buf[o+i]);
  return (lo << 32n) | hi;
}
function ADD64(a, b) { return (a + b) & MASK64; }
function ROTR64(x, n) { return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & MASK64; }
function bG(v, a, b, c, d, x, y) {
  v[a]=ADD64(ADD64(v[a],v[b]),x); v[d]=ROTR64(v[d]^v[a],32);
  v[c]=ADD64(v[c],v[d]); v[b]=ROTR64(v[b]^v[c],24);
  v[a]=ADD64(ADD64(v[a],v[b]),y); v[d]=ROTR64(v[d]^v[a],16);
  v[c]=ADD64(v[c],v[d]); v[b]=ROTR64(v[b]^v[c],63);
}
function bCompress(ctx, last) {
  const v = new Array(16), m = new Array(16);
  for (let i=0;i<8;i++) v[i]=ctx.h[i];
  for (let i=0;i<8;i++) v[8+i]=(BLAKE2B_IV[i*2+1]<<32n)|BLAKE2B_IV[i*2];
  v[12]^=ctx.t&MASK64; v[13]^=(ctx.t>>64n)&MASK64;
  if(last) v[14]=~v[14]&MASK64;
  for (let i=0;i<16;i++) m[i]=LOAD64(ctx.b,i*8);
  for (let i=0;i<12;i++) {
    const s=SIGMA[i];
    bG(v,0,4,8,12,m[s[0]],m[s[1]]); bG(v,1,5,9,13,m[s[2]],m[s[3]]);
    bG(v,2,6,10,14,m[s[4]],m[s[5]]); bG(v,3,7,11,15,m[s[6]],m[s[7]]);
    bG(v,0,5,10,15,m[s[8]],m[s[9]]); bG(v,1,6,11,12,m[s[10]],m[s[11]]);
    bG(v,2,7,8,13,m[s[12]],m[s[13]]); bG(v,3,4,9,14,m[s[14]],m[s[15]]);
  }
  for (let i=0;i<8;i++) ctx.h[i]=ctx.h[i]^v[i]^v[i+8];
}
function blake2bInit(outlen) {
  const ctx={h:new Array(8),b:new Uint8Array(128),c:0,t:0n,outlen};
  for (let i=0;i<8;i++) ctx.h[i]=(BLAKE2B_IV[i*2+1]<<32n)|BLAKE2B_IV[i*2];
  ctx.h[0]^=BigInt(0x01010000^outlen); return ctx;
}
function blake2bUpdate(ctx, input) {
  for (let i=0;i<input.length;i++) {
    if(ctx.c===128){ctx.t+=128n;bCompress(ctx,false);ctx.c=0;}
    ctx.b[ctx.c++]=input[i];
  }
}
function blake2bFinal(ctx) {
  ctx.t+=BigInt(ctx.c); while(ctx.c<128) ctx.b[ctx.c++]=0;
  bCompress(ctx,true);
  const out=new Uint8Array(ctx.outlen);
  for(let i=0;i<ctx.outlen;i++) out[i]=Number((ctx.h[i>>3]>>BigInt(8*(i&7)))&0xFFn);
  return out;
}
function blake2b256(data) {
  if(typeof data==='string') data=new TextEncoder().encode(data);
  const ctx=blake2bInit(32); blake2bUpdate(ctx,data); return blake2bFinal(ctx);
}
function blake2b256Multi(...inputs) {
  const ctx=blake2bInit(32);
  for(const input of inputs) {
    blake2bUpdate(ctx, typeof input==='string' ? new TextEncoder().encode(input) : input);
  }
  return blake2bFinal(ctx);
}

// --- SRP-6a ---
const N_HEX='ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07fc3192943db56050a37329cbb4a099ed8193e0757767a13dd52312ab4b03310dcd7f48a9da04fd50e8083969edb767b0cf6095179a163ab3661a05fbd5faaae82918a9962f0b93b855f97993ec975eeaa80d740adbf4ff747359d041d5c33ea71d281e446b14773bca97b43a23fb801676bd207a436c6481f1d2b9078717461a5b9d32e688f87748544523b524b0d57d5ea77a2775d2ecfa032cfbdbf52fb3786160279004e57ae6af874e7303ce53299ccc041c7bc308d82a5698f3a8d0c38271ae35f8e9dbfbb694b5c803d89f7ae435de236d525f54759b65e372fcd68ef20fa7111f9e4aff73';
const SRP_N=BigInt('0x'+N_HEX);
const SRP_g=2n;
const fieldSize=N_HEX.length/2;
function hexToBytes(h){const b=new Uint8Array(h.length/2);for(let i=0;i<h.length;i+=2)b[i/2]=parseInt(h.substr(i,2),16);return b;}
function bytesToHex(b){return Array.from(b).map(x=>x.toString(16).padStart(2,'0')).join('');}
function bigintToMinBytes(n){if(n===0n)return new Uint8Array([0]);let h=n.toString(16);if(h.length%2)h='0'+h;return hexToBytes(h);}
function pad(n){let h=n.toString(16);if(h.length%2)h='0'+h;while(h.length<fieldSize*2)h='00'+h;return hexToBytes(h);}
function sH(...ba){return blake2b256Multi(...ba);}
function sHBigInt(...ba){return BigInt('0x'+bytesToHex(sH(...ba)));}
function modPow(base,exp,mod){base=((base%mod)+mod)%mod;let r=1n;while(exp>0n){if(exp&1n)r=(r*base)%mod;exp>>=1n;base=(base*base)%mod;}return r;}
function randomBigInt(bits){const a=new Uint8Array(bits/8);crypto.getRandomValues(a);return BigInt('0x'+bytesToHex(a));}
function computeK(){return sHBigInt(bigintToMinBytes(SRP_N),pad(SRP_g));}

function srpLogin(email, password) {
  const ih=blake2b256(email), ph=blake2b256(password);
  const a=randomBigInt(fieldSize*8);
  const A=modPow(SRP_g,a,SRP_N);
  const k=computeK();
  const credentials=bytesToHex(ih)+':'+bytesToHex(bigintToMinBytes(A));
  return {
    credentials,
    generate(serverCreds) {
      const parts=serverCreds.split(':');
      const salt=hexToBytes(parts[0]);
      const B=BigInt('0x'+parts[1]);
      if(B%SRP_N===0n) throw new Error('Invalid B');
      const u=sHBigInt(pad(A),pad(B));
      if(u===0n) throw new Error('Invalid u');
      const x=sHBigInt(ih,ph,salt);
      const gx=modPow(SRP_g,x,SRP_N);
      let t1=(B-k*gx)%SRP_N; if(t1<0n)t1+=SRP_N;
      const S=modPow(t1,a+u*x,SRP_N);
      const K=sH(bigintToMinBytes(S));
      const M=sH(K,bigintToMinBytes(A),bigintToMinBytes(B),ih,salt,bigintToMinBytes(SRP_N),bigintToMinBytes(SRP_g));
      return {proof:bytesToHex(M), K, M, verify(sp){return bytesToHex(sH(K,M))===sp;}};
    }
  };
}

// --- Crypto helpers ---
function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
async function deriveKey(password, email) {
  const enc = new TextEncoder();
  const km = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('vault-internal:' + email), iterations: 600000, hash: 'SHA-256' },
    km, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
  );
}
async function encryptData(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  const c = new Uint8Array(iv.length + ct.byteLength);
  c.set(iv); c.set(new Uint8Array(ct), iv.length);
  return bytesToBase64(c);
}
async function decryptData(key, encoded) {
  const c = Uint8Array.from(atob(encoded), x => x.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: c.slice(0, 12) }, key, c.slice(12));
  return new TextDecoder().decode(pt);
}
async function exportKey(key) { return bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', key))); }
async function importKey(b64) {
  return crypto.subtle.importKey('raw', Uint8Array.from(atob(b64), c => c.charCodeAt(0)), { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function decryptPrivateKey(encKey, encrypted) {
  return crypto.subtle.importKey('jwk', JSON.parse(await decryptData(encKey, encrypted)), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
}
async function decryptWithPrivateKey(privKey, encoded) {
  const pt = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privKey, Uint8Array.from(atob(encoded), c => c.charCodeAt(0)));
  return new TextDecoder().decode(pt);
}
async function importVaultKey(b64) {
  return crypto.subtle.importKey('raw', Uint8Array.from(atob(b64), c => c.charCodeAt(0)), { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function exportRsaKey(rsaKey) { return JSON.stringify(await crypto.subtle.exportKey('jwk', rsaKey)); }
async function importRsaKey(jwkStr) { return crypto.subtle.importKey('jwk', JSON.parse(jwkStr), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']); }

// --- Constants & State ---
const DEFAULT_SERVER_URL = 'https://opensesamo.com';
const LEGACY_SERVER_URL = 'https://maspassword-113854647415.europe-southwest1.run.app';
const ALL_ACCOUNTS = '__all__';
const AUTOLOCK_ALARM = 'sesamo-autolock';
const MODE_TTL_MS = 300000;
const PENDING_TTL_MS = 60000;
const DEFAULT_SETTINGS = {
  autoLockMinutes: 15,
  autoCopyTotp: true,
  clipboardClearSeconds: 30,
  inlineAutofill: true,
  neverSaveDomains: [],
};

let serverUrl = DEFAULT_SERVER_URL;
let accounts = [];            // [{ id, serverUrl, email, displayName, token, deviceId, encryptedPrivateKey, isDeviceToken }]
let activeAccountId = null;   // account.id | ALL_ACCOUNTS | null
const ramSessions = new Map(); // accountId -> { token, encKey, privateKey, vaultsCache, vaultKeyCache, allItemsCache, cachePrimed }
let pendingSSO = null;        // { serverUrl, token, deviceId, isDeviceToken, email, displayName, encryptedPrivateKey }
let serverMode = null;        // { url, theme, providers, passwordLogin, serverVersion, at }
let settings = { ...DEFAULT_SETTINGS };

function normalizeServerUrl(raw) {
  let u = (raw || '').trim();
  if (!u) return DEFAULT_SERVER_URL;
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  u = u.replace(/\/+$/, '');
  return u === LEGACY_SERVER_URL ? DEFAULT_SERVER_URL : u;
}

function makeAccountId(srv, email) {
  return normalizeServerUrl(srv).toLowerCase() + '|' + (email || '').trim().toLowerCase();
}

function findAccount(id) { return accounts.find(a => a.id === id) || null; }
function isAccountUnlocked(id) {
  const s = ramSessions.get(id);
  return !!(s && s.token && s.encKey);
}
function anyUnlocked() {
  for (const a of accounts) if (isAccountUnlocked(a.id)) return true;
  return false;
}
function unlockedAccounts() { return accounts.filter(a => isAccountUnlocked(a.id)); }
function isShowingAll() { return activeAccountId === ALL_ACCOUNTS && accounts.length > 1; }
function focusedAccount() {
  if (activeAccountId && activeAccountId !== ALL_ACCOUNTS) {
    const a = findAccount(activeAccountId);
    if (a) return a;
  }
  return unlockedAccounts()[0] || accounts[0] || null;
}
function isActiveUnlocked() {
  if (isShowingAll()) return anyUnlocked();
  return !!(activeAccountId && isAccountUnlocked(activeAccountId));
}
function isAnySesamoServer(url) {
  if (!url) return false;
  if (sameServerOrigin(url, serverUrl)) return true;
  return accounts.some(a => sameServerOrigin(url, a.serverUrl));
}
function hostOf(url) {
  try { return new URL(url).hostname.replace(/^www\./, ''); } catch { return url || ''; }
}
async function deviceLabel() {
  try {
    const info = await chrome.runtime.getPlatformInfo();
    const osMap = { mac: 'macOS', win: 'Windows', linux: 'Linux', cros: 'ChromeOS', android: 'Android' };
    return `Chrome (${osMap[info.os] || info.os})`;
  } catch { return 'Chrome'; }
}

// --- Persistence ---
async function persistAccounts() {
  const persisted = accounts.filter(a => a.isDeviceToken !== false);
  await chrome.storage.local.set({ accounts: persisted, activeAccountId, serverUrl });
}

async function persistSessions() {
  const out = {};
  for (const [id, s] of ramSessions.entries()) {
    if (!s.encKey || !s.token) continue;
    out[id] = {
      token: s.token,
      encKeyB64: await exportKey(s.encKey),
      privateKeyJwk: s.privateKey ? await exportRsaKey(s.privateKey) : null,
      // Include transient account metadata for non-device-token (JWT) sessions.
      transientAccount: findAccount(id)?.isDeviceToken === false ? findAccount(id) : null,
    };
  }
  await chrome.storage.session.set({ sessions: out });
  await scheduleAutoLock();
}

async function restoreSession() {
  const local = await chrome.storage.local.get(['serverUrl', 'accounts', 'activeAccountId', 'linkedAccount', 'vaultCache', 'vaultCaches', 'settings', 'serverModeCache']);
  serverUrl = normalizeServerUrl(local.serverUrl || DEFAULT_SERVER_URL);
  if (local.settings) settings = { ...DEFAULT_SETTINGS, ...local.settings };
  if (!serverMode && local.serverModeCache?.url === serverUrl) serverMode = local.serverModeCache;

  // Load or migrate legacy single-account record.
  if (Array.isArray(local.accounts)) {
    accounts = local.accounts.map(a => ({ ...a, serverUrl: normalizeServerUrl(a.serverUrl), id: a.id || makeAccountId(a.serverUrl, a.email) }));
  } else if (local.linkedAccount && local.linkedAccount.token && local.linkedAccount.email) {
    const srv = normalizeServerUrl(local.linkedAccount.serverUrl);
    const id = makeAccountId(srv, local.linkedAccount.email);
    accounts = [{ ...local.linkedAccount, serverUrl: srv, id, isDeviceToken: true }];
    const caches = local.vaultCaches || {};
    if (local.vaultCache && !caches[id]) caches[id] = local.vaultCache;
    await chrome.storage.local.set({ accounts, activeAccountId: id, vaultCaches: caches });
    await chrome.storage.local.remove(['linkedAccount', 'vaultCache']);
  } else {
    accounts = [];
  }

  // Restore memory-only unlocked keys (including transient JWT sessions).
  const sess = await chrome.storage.session.get(['sessions', 'token', 'encKeyB64', 'privateKeyJwk', 'pendingSSO']);
  if (!pendingSSO && sess.pendingSSO) pendingSSO = sess.pendingSSO;

  if (sess.sessions && typeof sess.sessions === 'object') {
    for (const [id, entry] of Object.entries(sess.sessions)) {
      if (entry.transientAccount && !findAccount(id)) {
        accounts.push(entry.transientAccount);
      }
      if (!ramSessions.has(id) && entry.encKeyB64 && entry.token) {
        ramSessions.set(id, {
          token: entry.token,
          encKey: await importKey(entry.encKeyB64),
          privateKey: entry.privateKeyJwk ? await importRsaKey(entry.privateKeyJwk) : null,
          vaultsCache: [],
          vaultKeyCache: {},
          allItemsCache: [],
          cachePrimed: false,
        });
      }
    }
  } else if (sess.encKeyB64 && sess.token && accounts.length === 1 && !ramSessions.has(accounts[0].id)) {
    // Legacy session upgrade.
    ramSessions.set(accounts[0].id, {
      token: sess.token,
      encKey: await importKey(sess.encKeyB64),
      privateKey: sess.privateKeyJwk ? await importRsaKey(sess.privateKeyJwk) : null,
      vaultsCache: [],
      vaultKeyCache: {},
      allItemsCache: [],
      cachePrimed: false,
    });
  }

  const savedActive = local.activeAccountId;
  if (savedActive === ALL_ACCOUNTS && accounts.length > 1) {
    activeAccountId = ALL_ACCOUNTS;
  } else if (savedActive && findAccount(savedActive)) {
    activeAccountId = savedActive;
  } else {
    activeAccountId = accounts[0]?.id || null;
  }
}

async function scheduleAutoLock() {
  await chrome.alarms.clear(AUTOLOCK_ALARM);
  const mins = Number(settings.autoLockMinutes);
  if (anyUnlocked() && mins > 0) {
    await chrome.alarms.create(AUTOLOCK_ALARM, { delayInMinutes: mins });
  }
}
function touchActivity() { if (anyUnlocked()) scheduleAutoLock().catch(() => {}); }

// --- API ---
async function apiFor(baseUrl, bearer, method, path, body, { accountIdOn401 } = {}) {
  // X-Sesamo-Own-Key: we understand has_own_key in vault listings.
  const opts = { method, headers: { Accept: 'application/json', 'X-Sesamo-Own-Key': '1' } };
  if (bearer) opts.headers['Authorization'] = 'Bearer ' + bearer;
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(baseUrl + path, opts);
  const data = res.status !== 204 ? await res.json().catch(() => null) : null;
  if (res.status === 401 && bearer && accountIdOn401) {
    const acct = findAccount(accountIdOn401);
    if (acct?.isDeviceToken) await logoutAccount(accountIdOn401, { skipRevoke: true });
    else await lockAccount(accountIdOn401);
    throw new Error('session expired');
  }
  if (!res.ok) {
    throw Object.assign(new Error(data?.error?.message || `HTTP ${res.status}`), { code: data?.error?.code });
  }
  return data;
}

function reportAudit(accountId, action, extra = {}) {
  const acct = findAccount(accountId);
  const s = ramSessions.get(accountId);
  if (!acct || !s?.token) return;
  apiFor(acct.serverUrl, s.token, 'POST', '/api/audit', { action, ...extra }).catch(() => {});
}

async function fetchServerMode(force = false, targetUrl = serverUrl) {
  const url = normalizeServerUrl(targetUrl);
  if (!force && serverMode && serverMode.url === url && Date.now() - serverMode.at < MODE_TTL_MS) {
    return serverMode;
  }
  try {
    const res = await fetch(url + '/auth/mode', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const m = await res.json();
    serverMode = {
      url,
      theme: m.default_theme || '',
      providers: m.sso_providers || [],
      passwordLogin: m.password_login !== false,
      serverVersion: m.version || '',
      at: Date.now(),
    };
    await chrome.storage.local.set({ serverModeCache: serverMode });
  } catch {}
  return serverMode;
}

// --- Per-account cache & sync ---
function sortItems(list) {
  list.sort((a, b) => {
    const fa = a.data?.favorite ? 1 : 0;
    const fb = b.data?.favorite ? 1 : 0;
    if (fa !== fb) return fb - fa;
    return (a.data?.title || '').localeCompare(b.data?.title || '', undefined, { sensitivity: 'base' });
  });
}

async function getVaultKey(acct, s, vault, wrappedOverride) {
  if (!usesOwnKey(vault)) return s.encKey;
  if (s.vaultKeyCache[vault.id]) return s.vaultKeyCache[vault.id];
  if (!s.privateKey) return null;
  let encVaultKey = wrappedOverride || vault.encrypted_vault_key;
  if (!encVaultKey) {
    const resp = await apiFor(acct.serverUrl, s.token, 'GET', `/api/vaults/${vault.id}/key`, undefined, { accountIdOn401: acct.id });
    encVaultKey = resp.encrypted_vault_key;
  }
  const key = await importVaultKey(await decryptWithPrivateKey(s.privateKey, encVaultKey));
  s.vaultKeyCache[vault.id] = key;
  return key;
}

async function hydrateAccountFromCache(acct, cache) {
  const s = ramSessions.get(acct.id);
  if (!s || !s.encKey || !cache) return false;
  s.vaultKeyCache = {};
  s.vaultsCache = [];
  s.allItemsCache = [];
  const namesById = {};
  for (const v of cache.vaults || []) {
    try {
      const key = await getVaultKey(acct, s, v, v.encrypted_vault_key);
      if (!key) continue;
      let name = 'Bóveda';
      try { name = await decryptData(key, v.name_encrypted); } catch {}
      namesById[v.id] = name;
      s.vaultsCache.push({ id: v.id, name_encrypted: v.name_encrypted, team_id: v.team_id || null, has_own_key: !!v.has_own_key, name, accountId: acct.id, accountEmail: acct.email });
    } catch {}
  }
  for (const item of cache.items || []) {
    const owner = s.vaultsCache.find(v => v.id === item.vault_id);
    if (!owner) continue;
    const key = usesOwnKey(owner) ? s.vaultKeyCache[item.vault_id] : s.encKey;
    if (!key) continue;
    try {
      const data = JSON.parse(await decryptData(key, item.data_encrypted));
      s.allItemsCache.push({
        accountId: acct.id,
        accountEmail: acct.email,
        vaultId: item.vault_id,
        vaultName: namesById[item.vault_id] || '',
        itemId: item.id,
        version: item.version || 1,
        data,
      });
    } catch {}
  }
  sortItems(s.allItemsCache);
  s.cachePrimed = true;
  return true;
}

async function refreshAccount(acct) {
  const s = ramSessions.get(acct.id);
  if (!s || !s.encKey || !s.token) return;
  const rawVaults = (await apiFor(acct.serverUrl, s.token, 'GET', '/api/vaults', undefined, { accountIdOn401: acct.id })) || [];
  const cachedVaults = [];
  const cachedItems = [];
  const nextVaults = [];
  const nextItems = [];
  s.vaultKeyCache = {};

  for (const vault of rawVaults) {
    let wrappedKey = null;
    let key;
    try {
      if (usesOwnKey(vault)) {
        const resp = await apiFor(acct.serverUrl, s.token, 'GET', `/api/vaults/${vault.id}/key`, undefined, { accountIdOn401: acct.id });
        wrappedKey = resp.encrypted_vault_key;
        key = await getVaultKey(acct, s, vault, wrappedKey);
      } else {
        key = s.encKey;
      }
    } catch { continue; }
    if (!key) continue;

    let name = 'Bóveda';
    try { name = await decryptData(key, vault.name_encrypted); } catch {}
    nextVaults.push({ id: vault.id, name_encrypted: vault.name_encrypted, team_id: vault.team_id || null, has_own_key: !!vault.has_own_key, name, accountId: acct.id, accountEmail: acct.email });
    cachedVaults.push({ id: vault.id, name_encrypted: vault.name_encrypted, team_id: vault.team_id || null, has_own_key: !!vault.has_own_key, encrypted_vault_key: wrappedKey });

    const items = (await apiFor(acct.serverUrl, s.token, 'GET', `/api/vaults/${vault.id}/items`, undefined, { accountIdOn401: acct.id })) || [];
    for (const item of items) {
      cachedItems.push({ id: item.id, vault_id: vault.id, data_encrypted: item.data_encrypted, version: item.version || 1 });
      try {
        const data = JSON.parse(await decryptData(key, item.data_encrypted));
        nextItems.push({ accountId: acct.id, accountEmail: acct.email, vaultId: vault.id, vaultName: name, itemId: item.id, version: item.version || 1, data });
      } catch {}
    }
  }

  s.vaultsCache = nextVaults;
  s.allItemsCache = nextItems;
  sortItems(s.allItemsCache);
  s.cachePrimed = true;

  const { vaultCaches = {} } = await chrome.storage.local.get('vaultCaches');
  vaultCaches[acct.id] = {
    fetchedAt: Date.now(),
    email: acct.email,
    encryptedPrivateKey: acct.encryptedPrivateKey || '',
    vaults: cachedVaults,
    items: cachedItems,
  };
  await chrome.storage.local.set({ vaultCaches });
}

async function refreshAllUnlocked() {
  for (const acct of unlockedAccounts()) {
    await refreshAccount(acct).catch(() => {});
  }
  await updateActiveBadge();
  await rebuildContextMenus();
}

async function ensureAllCachesPrimed() {
  const { vaultCaches = {} } = await chrome.storage.local.get('vaultCaches');
  let primedAny = false;
  for (const acct of unlockedAccounts()) {
    const s = ramSessions.get(acct.id);
    if (!s || s.cachePrimed) continue;
    const cached = vaultCaches[acct.id];
    if (cached) {
      await hydrateAccountFromCache(acct, cached);
      primedAny = true;
      if (Date.now() - (cached.fetchedAt || 0) > 120000) {
        refreshAccount(acct).then(() => updateActiveBadge()).catch(() => {});
      }
    } else {
      await refreshAccount(acct).catch(() => {});
      primedAny = true;
    }
  }
  if (primedAny) await updateActiveBadge();
}

// --- Auth ---
async function mintDeviceToken(bearerJwt, baseUrl) {
  try {
    const dev = await apiFor(baseUrl, bearerJwt, 'POST', '/api/devices', { name: await deviceLabel() });
    if (dev?.token) return { deviceId: dev.id, token: dev.token };
  } catch {}
  return null;
}

function upsertAccount(acct) {
  const idx = accounts.findIndex(a => a.id === acct.id);
  if (idx >= 0) accounts[idx] = acct;
  else accounts.push(acct);
}

async function ssoStart(providerId) {
  const redirectUri = chrome.identity.getRedirectURL('sso');
  const startUrl = serverUrl + '/auth/sso/' + encodeURIComponent(providerId) +
    '/start?ext_redirect=' + encodeURIComponent(redirectUri);
  const finalUrl = await chrome.identity.launchWebAuthFlow({ url: startUrl, interactive: true });
  const m = /#sso=([^&]+)/.exec(finalUrl || '');
  if (!m) return { cancelled: true };
  const ssoToken = decodeURIComponent(m[1]);

  const session = await apiFor(serverUrl, ssoToken, 'GET', '/api/auth/session');
  if (!session.encryption_setup) return { needsSetup: true, email: session.email };
  pendingSSO = {
    serverUrl,
    token: session.token || ssoToken,
    email: session.email,
    displayName: session.display_name || '',
    encryptedPrivateKey: session.encrypted_private_key,
  };
  await chrome.storage.session.set({ pendingSSO });
  return { email: session.email, serverUrl };
}

async function unlockWithPassword(password, targetAccountId) {
  if (pendingSSO && !targetAccountId) {
    const p = pendingSSO;
    const key = await deriveKey(password, p.email);
    let priv;
    try { priv = await decryptPrivateKey(key, p.encryptedPrivateKey); }
    catch { return { wrongPassword: true }; }

    const minted = await mintDeviceToken(p.token, p.serverUrl);
    const id = makeAccountId(p.serverUrl, p.email);
    const acct = {
      id,
      serverUrl: p.serverUrl,
      email: p.email,
      displayName: p.displayName || '',
      token: minted?.token || p.token,
      deviceId: minted?.deviceId || null,
      isDeviceToken: !!minted,
      encryptedPrivateKey: p.encryptedPrivateKey,
    };
    upsertAccount(acct);
    ramSessions.set(id, { token: acct.token, encKey: key, privateKey: priv, vaultsCache: [], vaultKeyCache: {}, allItemsCache: [], cachePrimed: false });
    activeAccountId = id;
    pendingSSO = null;
    await chrome.storage.session.remove('pendingSSO');
    await persistAccounts();
    await persistSessions();
    await refreshAccount(acct);
    await updateActiveBadge();
    await rebuildContextMenus();
    return { ok: true, accountId: id };
  }

  const acct = findAccount(targetAccountId) || focusedAccount();
  if (!acct) return { error: 'No linked account' };
  let encPriv = acct.encryptedPrivateKey;
  let email = acct.email;
  if (!encPriv) {
    const online = await apiFor(acct.serverUrl, acct.token, 'GET', '/api/auth/session', undefined, { accountIdOn401: acct.id });
    encPriv = online.encrypted_private_key;
    email = online.email || email;
    acct.encryptedPrivateKey = encPriv;
    acct.email = email;
    await persistAccounts();
  }
  const key = await deriveKey(password, email);
  let priv;
  try { priv = await decryptPrivateKey(key, encPriv); }
  catch { return { wrongPassword: true }; }

  ramSessions.set(acct.id, { token: acct.token, encKey: key, privateKey: priv, vaultsCache: [], vaultKeyCache: {}, allItemsCache: [], cachePrimed: false });
  if (!activeAccountId) activeAccountId = acct.id;
  await persistAccounts();
  await persistSessions();

  const { vaultCaches = {} } = await chrome.storage.local.get('vaultCaches');
  if (vaultCaches[acct.id]) {
    await hydrateAccountFromCache(acct, vaultCaches[acct.id]);
    refreshAccount(acct).then(() => updateActiveBadge()).catch(() => {});
  } else {
    await refreshAccount(acct);
  }
  await updateActiveBadge();
  await rebuildContextMenus();
  return { ok: true, accountId: acct.id };
}

async function loginSRP(email, password) {
  const client = srpLogin(email, password);
  const step1 = await apiFor(serverUrl, null, 'POST', '/auth/login/step1', { email, client_public: client.credentials });
  const result = client.generate(step1.server_public);
  const step2 = await apiFor(serverUrl, null, 'POST', '/auth/login/step2', { session_id: step1.session_id, client_proof: result.proof });
  if (!result.verify(step2.server_proof)) throw new Error('Server verification failed');

  const key = await deriveKey(password, email);
  const priv = step2.encrypted_private_key ? await decryptPrivateKey(key, step2.encrypted_private_key) : null;
  const minted = await mintDeviceToken(step2.token, serverUrl);
  const id = makeAccountId(serverUrl, email);
  const acct = {
    id,
    serverUrl,
    email,
    displayName: '',
    token: minted?.token || step2.token,
    deviceId: minted?.deviceId || null,
    isDeviceToken: !!(minted && step2.encrypted_private_key),
    encryptedPrivateKey: step2.encrypted_private_key || '',
  };
  upsertAccount(acct);
  ramSessions.set(id, { token: acct.token, encKey: key, privateKey: priv, vaultsCache: [], vaultKeyCache: {}, allItemsCache: [], cachePrimed: false });
  activeAccountId = id;
  await persistAccounts();
  await persistSessions();
  await refreshAccount(acct);
  await updateActiveBadge();
  await rebuildContextMenus();
  return { ok: true, accountId: id };
}

function parsePairingPayload(raw) {
  const compact = (raw || '').replace(/\s+/g, '');
  if (!compact) throw new Error('Empty code');
  if (/^mpd_[0-9a-f-]{36}_[A-Za-z0-9_-]+$/i.test(compact)) return { token: compact, serverUrl: null };
  let b64 = compact.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const obj = JSON.parse(atob(b64));
  if (obj.v !== 1 || !obj.srv || !obj.tok) throw new Error('Invalid pairing code');
  return { serverUrl: normalizeServerUrl(obj.srv), email: obj.email || '', token: obj.tok };
}

async function linkWithCode(rawCode, password, fallbackServerUrl) {
  const parsed = parsePairingPayload(rawCode);
  const srv = normalizeServerUrl(parsed.serverUrl || fallbackServerUrl || serverUrl);
  const session = await apiFor(srv, parsed.token, 'GET', '/api/auth/session');
  if (!session.encryption_setup || !session.encrypted_private_key) return { needsSetup: true, email: session.email };
  const key = await deriveKey(password, session.email);
  let priv;
  try { priv = await decryptPrivateKey(key, session.encrypted_private_key); }
  catch { return { wrongPassword: true }; }

  const id = makeAccountId(srv, session.email);
  const acct = {
    id, serverUrl: srv, email: session.email, displayName: session.display_name || '',
    token: parsed.token, deviceId: null, isDeviceToken: true,
    encryptedPrivateKey: session.encrypted_private_key,
  };
  serverUrl = srv;
  upsertAccount(acct);
  ramSessions.set(id, { token: acct.token, encKey: key, privateKey: priv, vaultsCache: [], vaultKeyCache: {}, allItemsCache: [], cachePrimed: false });
  activeAccountId = id;
  await persistAccounts();
  await persistSessions();
  await fetchServerMode(true, srv);
  await refreshAccount(acct);
  await updateActiveBadge();
  await rebuildContextMenus();
  return { ok: true, accountId: id };
}

async function lockAccount(id) {
  const acct = findAccount(id);
  ramSessions.delete(id);
  if (acct && acct.isDeviceToken === false) {
    accounts = accounts.filter(a => a.id !== id);
    if (activeAccountId === id) activeAccountId = accounts[0]?.id || null;
  }
  await persistAccounts();
  await persistSessions();
  await updateActiveBadge();
  await rebuildContextMenus();
}

async function lockAll() {
  ramSessions.clear();
  pendingSSO = null;
  accounts = accounts.filter(a => a.isDeviceToken !== false);
  if (activeAccountId && activeAccountId !== ALL_ACCOUNTS && !findAccount(activeAccountId)) {
    activeAccountId = accounts[0]?.id || null;
  }
  if (activeAccountId === ALL_ACCOUNTS && accounts.length <= 1) {
    activeAccountId = accounts[0]?.id || null;
  }
  await chrome.alarms.clear(AUTOLOCK_ALARM);
  await chrome.storage.session.clear();
  await persistAccounts();
  await updateActiveBadge();
  await rebuildContextMenus();
}

async function logoutAccount(id, { skipRevoke = false } = {}) {
  const acct = findAccount(id) || focusedAccount();
  if (!acct) {
    pendingSSO = null;
    await chrome.storage.session.remove('pendingSSO');
    return;
  }
  if (!skipRevoke && acct.deviceId && acct.token) {
    try {
      await fetch(`${acct.serverUrl}/api/devices/${encodeURIComponent(acct.deviceId)}`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer ' + acct.token },
      });
    } catch {}
  }
  ramSessions.delete(acct.id);
  accounts = accounts.filter(a => a.id !== acct.id);
  const { vaultCaches = {} } = await chrome.storage.local.get('vaultCaches');
  delete vaultCaches[acct.id];
  await chrome.storage.local.set({ vaultCaches });

  if (activeAccountId === acct.id || (activeAccountId === ALL_ACCOUNTS && accounts.length <= 1)) {
    activeAccountId = unlockedAccounts()[0]?.id || accounts[0]?.id || null;
  }
  await persistAccounts();
  await persistSessions();
  await updateActiveBadge();
  await rebuildContextMenus();
}

// --- Aggregation & Matching (across all unlocked accounts for autofill) ---
function allUnlockedItems() {
  const out = [];
  for (const a of unlockedAccounts()) {
    const s = ramSessions.get(a.id);
    if (s) out.push(...s.allItemsCache);
  }
  sortItems(out);
  return out;
}

function visibleItemsForPopup() {
  if (isShowingAll()) return allUnlockedItems();
  const s = activeAccountId ? ramSessions.get(activeAccountId) : null;
  return s ? [...s.allItemsCache] : [];
}

function vaultsForScope(allUnlocked = false) {
  const list = allUnlocked || isShowingAll() ? unlockedAccounts() : (activeAccountId && isAccountUnlocked(activeAccountId) ? [findAccount(activeAccountId)].filter(Boolean) : []);
  const out = [];
  for (const a of list) {
    const s = ramSessions.get(a.id);
    if (s) out.push(...s.vaultsCache.map(v => ({ id: v.id, name: v.name, team_id: v.team_id, accountId: a.id, accountEmail: a.email })));
  }
  return out;
}

function matchItems(url) {
  if (!url || !anyUnlocked()) return [];
  return allUnlockedItems().filter(item => {
    const type = item.data?.type || 'login';
    return type === 'login' && item.data?.url && domainsMatchItem(url, item.data.url);
  });
}

function cardItems() {
  return allUnlockedItems().filter(item => item.data?.type === 'card');
}

function itemSummary(item) {
  const d = item.data || {};
  return {
    itemId: item.itemId,
    vaultId: item.vaultId,
    vaultName: item.vaultName || '',
    accountId: item.accountId,
    accountEmail: accounts.length > 1 ? item.accountEmail : '',
    type: d.type || 'login',
    title: d.title || '',
    username: d.username || '',
    url: d.url || '',
    icon: d.icon || '',
    hasPassword: !!d.password,
    hasTotp: !!extractTotpConfig(d),
    hasPasskey: !!(d.passkey && d.passkey.rpId),
    favorite: !!d.favorite,
  };
}

function cardSummary(item) {
  const d = item.data || {};
  return {
    itemId: item.itemId,
    accountId: item.accountId,
    accountEmail: accounts.length > 1 ? item.accountEmail : '',
    title: d.title || d.card_brand || 'Tarjeta',
    cardHolder: d.card_holder || '',
    brand: d.card_brand || '',
    last4: (d.card_number || '').replace(/\D/g, '').slice(-4),
    exp: d.card_exp || '',
  };
}

function findItemEntry(itemId, accountId) {
  if (accountId) {
    return ramSessions.get(accountId)?.allItemsCache.find(i => i.itemId === itemId) || null;
  }
  for (const s of ramSessions.values()) {
    const f = s.allItemsCache.find(i => i.itemId === itemId);
    if (f) return f;
  }
  return null;
}

// --- CRUD ---
async function persistLocalCache(accountId, updater) {
  const { vaultCaches = {} } = await chrome.storage.local.get('vaultCaches');
  const c = vaultCaches[accountId];
  if (!c) return;
  updater(c);
  c.fetchedAt = Date.now();
  vaultCaches[accountId] = c;
  await chrome.storage.local.set({ vaultCaches });
}

// Runs an item write; if the vault got its own key since we last synced, the
// server refuses the old one: sync and try once more.
async function withFreshVaultKey(acct, write) {
  try {
    return await write();
  } catch (e) {
    if (e.code !== 'STALE_VAULT_KEY') throw e;
    await refreshAccount(acct);
    return write();
  }
}

async function saveNewItem(vaultId, data, preferredAccountId) {
  await ensureAllCachesPrimed();
  let acct = preferredAccountId ? findAccount(preferredAccountId) : null;
  let vault = null;
  if (vaultId) {
    for (const a of unlockedAccounts()) {
      const v = ramSessions.get(a.id)?.vaultsCache.find(x => x.id === vaultId);
      if (v) { acct = a; vault = v; break; }
    }
  }
  if (!acct || !isAccountUnlocked(acct.id)) acct = unlockedAccounts().find(a => a.id === activeAccountId) || unlockedAccounts()[0];
  if (!acct) throw new Error('Locked');
  const s = ramSessions.get(acct.id);
  if (!vault) vault = s.vaultsCache.find(v => !v.team_id) || s.vaultsCache[0];
  if (!vault) throw new Error('Vault not found');

  let dataEnc;
  const created = await withFreshVaultKey(acct, async () => {
    const target = s.vaultsCache.find(v => v.id === vault.id) || vault;
    dataEnc = await encryptData(await getVaultKey(acct, s, target), JSON.stringify(data));
    return apiFor(acct.serverUrl, s.token, 'POST', `/api/vaults/${vault.id}/items`, {
      data_encrypted: dataEnc, own_key: usesOwnKey(target),
    }, { accountIdOn401: acct.id });
  });
  const entry = {
    accountId: acct.id, accountEmail: acct.email,
    vaultId: vault.id, vaultName: vault.name,
    itemId: created?.id, version: created?.version || 1, data,
  };
  s.allItemsCache.push(entry);
  sortItems(s.allItemsCache);
  await persistLocalCache(acct.id, c => {
    c.items = [...(c.items || []), { id: entry.itemId, vault_id: vault.id, data_encrypted: dataEnc, version: entry.version }];
  });
  await updateActiveBadge();
  return entry;
}

async function updateItem(itemId, nextData, accountId) {
  await ensureAllCachesPrimed();
  let item = findItemEntry(itemId, accountId);
  if (!item) throw new Error('Item not found');
  const acct = findAccount(item.accountId);
  const s = ramSessions.get(item.accountId);
  if (!acct || !s) throw new Error('Vault not found');
  let merged;
  let dataEnc;
  const updated = await withFreshVaultKey(acct, async () => {
    // Looked up again on a retry: the sync replaces both.
    item = findItemEntry(itemId, acct.id);
    if (!item) throw new Error('Item not found');
    const vault = s.vaultsCache.find(v => v.id === item.vaultId);
    if (!vault) throw new Error('Vault not found');
    merged = { ...item.data, ...nextData };
    if ((merged.type || 'login') === 'login' && merged.password && merged.password !== item.data?.password) {
      merged.pwChangedAt = Date.now();
    }
    dataEnc = await encryptData(await getVaultKey(acct, s, vault), JSON.stringify(merged));
    return apiFor(acct.serverUrl, s.token, 'PUT', `/api/vaults/${item.vaultId}/items/${itemId}`, {
      data_encrypted: dataEnc, version: item.version || 1, own_key: usesOwnKey(vault),
    }, { accountIdOn401: acct.id });
  });
  item.data = merged;
  item.version = updated?.version ?? (item.version || 1) + 1;
  sortItems(s.allItemsCache);
  await persistLocalCache(acct.id, c => {
    const idx = (c.items || []).findIndex(x => x.id === itemId);
    if (idx >= 0) c.items[idx] = { ...c.items[idx], data_encrypted: dataEnc, version: item.version };
  });
  await updateActiveBadge();
  return item;
}

async function deleteItem(itemId, accountId) {
  await ensureAllCachesPrimed();
  const item = findItemEntry(itemId, accountId);
  if (!item) throw new Error('Item not found');
  const acct = findAccount(item.accountId);
  const s = ramSessions.get(item.accountId);
  await apiFor(acct.serverUrl, s.token, 'DELETE', `/api/vaults/${item.vaultId}/items/${itemId}`, undefined, { accountIdOn401: acct.id });
  s.allItemsCache = s.allItemsCache.filter(x => x.itemId !== itemId);
  await persistLocalCache(acct.id, c => {
    c.items = (c.items || []).filter(x => x.id !== itemId);
  });
  await updateActiveBadge();
  return { ok: true };
}

// --- Integration keys (CLI, REST gateway, MCP) ---
function integrationSession(accountId) {
  const acct = findAccount(accountId);
  const s = ramSessions.get(accountId);
  if (!acct || !s?.encKey || !s.token) throw new Error('Locked');
  const api = (method, path, body) => apiFor(acct.serverUrl, s.token, method, path, body, { accountIdOn401: acct.id });
  return { acct, s, api };
}

async function listIntegrations(accountId) {
  const { acct, s, api } = integrationSession(accountId);
  await refreshAccount(acct); // the vault list must be current before granting
  const keys = await api('GET', '/api/integration-keys');
  // A server from before integration keys answers with the web app's HTML.
  if (!Array.isArray(keys)) return { unsupported: true };
  return {
    keys,
    serverUrl: acct.serverUrl,
    vaults: s.vaultsCache.map(v => ({ id: v.id, name: v.name, shared: !!v.team_id, needsRekey: !usesOwnKey(v) })),
  };
}

async function createIntegration({ accountId, name, access, expiresAt, vaultIds }) {
  const { acct, s, api } = integrationSession(accountId);
  if (!s.privateKey) throw new Error('Locked');
  const { user_id: userId } = await api('GET', '/api/auth/session');
  try {
    return await createIntegrationKey({
      api, name, access, expiresAt, userId,
      vaults: s.vaultsCache.filter(v => vaultIds.includes(v.id)),
      masterKey: s.encKey, privateKey: s.privateKey,
    });
  } finally {
    // Personal vaults may have a new key now, even if a later step failed.
    await refreshAccount(acct).catch(() => {});
  }
}

// --- Pending save ---
async function getPendingSaves() { return (await chrome.storage.session.get('pendingSaves')).pendingSaves || {}; }
async function setPendingSaves(p) { await chrome.storage.session.set({ pendingSaves: p }); }
function isDomainNeverSave(url) {
  const reg = registrableDomain((() => { try { return new URL(url).hostname; } catch { return ''; } })());
  return !!(reg && (settings.neverSaveDomains || []).includes(reg));
}

async function stagePendingSave(msg, sender) {
  const tabId = sender?.tab?.id;
  const origin = senderOrigin(sender);
  if (tabId == null || !origin || !anyUnlocked()) return { ok: false };
  if (isAnySesamoServer(origin) || isDomainNeverSave(origin)) return { ok: false };
  const username = (msg.username || '').trim();
  const password = msg.password || '';
  if (!password) return { ok: false };
  await ensureAllCachesPrimed();

  const pending = await getPendingSaves();
  const matches = matchItems(sender.url || origin);
  if (matches.some(i => (i.data.username || '') === username && i.data.password === password)) {
    delete pending[tabId]; await setPendingSaves(pending); return { ok: true, known: true };
  }
  const updatable = username ? matches.find(i => (i.data.username || '') === username && i.data.password !== password) : null;
  pending[tabId] = {
    username, password, url: origin,
    site: msg.site || registrableDomain(new URL(origin).hostname),
    at: Date.now(), kind: updatable ? 'update' : 'new',
    itemId: updatable?.itemId || null,
    accountId: updatable?.accountId || null,
    title: updatable?.data.title || '',
  };
  await setPendingSaves(pending);
  return { ok: true };
}

async function checkPendingSave(sender) {
  const tabId = sender?.tab?.id;
  if (tabId == null) return {};
  const pending = await getPendingSaves();
  const p = pending[tabId];
  if (!p) return {};
  if (Date.now() - p.at > PENDING_TTL_MS || !anyUnlocked() || isDomainNeverSave(p.url)) {
    delete pending[tabId]; await setPendingSaves(pending); return {};
  }
  if (!domainsMatch(sender.url || '', p.url)) return {};
  return { pending: { kind: p.kind, username: p.username, title: p.title, site: p.site } };
}

async function dismissPendingSave(sender, { never = false } = {}) {
  const tabId = sender?.tab?.id;
  if (tabId == null) return { ok: true };
  const pending = await getPendingSaves();
  const p = pending[tabId];
  if (never && p?.url) {
    const reg = registrableDomain((() => { try { return new URL(p.url).hostname; } catch { return ''; } })());
    if (reg && !(settings.neverSaveDomains || []).includes(reg)) {
      settings.neverSaveDomains = [...(settings.neverSaveDomains || []), reg];
      await chrome.storage.local.set({ settings });
    }
  }
  delete pending[tabId];
  await setPendingSaves(pending);
  return { ok: true };
}

async function commitPendingSave(msg, sender) {
  const tabId = sender?.tab?.id;
  const pending = await getPendingSaves();
  const p = tabId != null ? pending[tabId] : null;
  if (!p) return { error: 'Nothing to save' };
  if (!anyUnlocked()) return { error: 'Locked' };
  await ensureAllCachesPrimed();
  delete pending[tabId];
  await setPendingSaves(pending);

  if (p.kind === 'update' && p.itemId) {
    await updateItem(p.itemId, { password: p.password, pwChangedAt: Date.now() }, p.accountId);
    return { ok: true, updated: true };
  }
  await saveNewItem(msg.vaultId, {
    type: 'login',
    title: (msg.title || '').trim() || p.site || p.url,
    username: (msg.username !== undefined ? msg.username : p.username).trim(),
    password: p.password,
    url: p.url,
    notes: '',
    pwChangedAt: Date.now(),
  });
  return { ok: true, created: true };
}

chrome.tabs.onRemoved.addListener(async tabId => {
  const pending = await getPendingSaves();
  if (pending[tabId]) { delete pending[tabId]; await setPendingSaves(pending); }
});

// --- Passkeys (across all unlocked accounts) ---
function senderOrigin(sender) {
  try {
    const raw = sender?.origin && sender.origin !== 'null' ? sender.origin : (sender?.url ? new URL(sender.url).origin : '');
    return /^https?:\/\//.test(raw) ? raw : null;
  } catch { return null; }
}
function isExtensionPage(sender) { return !!(sender?.url && sender.url.startsWith(chrome.runtime.getURL(''))); }
function passkeyItemsFor(rpId) { return allUnlockedItems().filter(it => it.data?.passkey?.rpId === rpId && it.data.passkey.privateKey); }
function resolveRpId(origin, requested) {
  const hostname = new URL(origin).hostname;
  const rpId = requested || hostname;
  return rpIdValidFor(hostname, rpId) ? rpId : null;
}
function clientDataFor(type, challengeB64, origin) {
  return JSON.stringify({ type, challenge: challengeB64, origin, crossOrigin: false });
}

async function passkeyCandidates(msg, sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { error: 'bad-origin' };
  if (!anyUnlocked()) return { locked: true, items: [] };
  await ensureAllCachesPrimed();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };
  let items = passkeyItemsFor(rpId);
  const allow = msg.allowCredentialIds || [];
  if (allow.length) items = items.filter(it => allow.includes(it.data.passkey.credentialId));
  return {
    rpId,
    items: items.map(it => ({
      itemId: it.itemId,
      accountId: it.accountId,
      accountEmail: accounts.length > 1 ? it.accountEmail : '',
      title: it.data.title || rpId,
      userName: it.data.passkey.userName || it.data.username || '',
      credentialId: it.data.passkey.credentialId,
    })),
  };
}

async function passkeyRegister(msg, sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { error: 'bad-origin' };
  if (!anyUnlocked()) return { locked: true };
  await ensureAllCachesPrimed();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };

  const existing = passkeyItemsFor(rpId);
  const excluded = msg.excludeCredentialIds || [];
  if (existing.some(it => excluded.includes(it.data.passkey.credentialId))) return { excluded: true };

  const { privateKeyJwk, x, y } = await generatePasskeyKeypair();
  const credentialId = randomCredentialId();
  const credentialIdB64 = b64urlEncode(credentialId);
  const passkey = {
    rpId, credentialId: credentialIdB64,
    userHandle: msg.userHandle || '', userName: msg.userName || '', userDisplayName: msg.userDisplayName || '',
    privateKey: privateKeyJwk, alg: ALG_ES256, createdAt: Date.now(),
  };

  const replaceable = existing.find(it => it.data.passkey.userHandle === passkey.userHandle && (!msg.vaultId || it.vaultId === msg.vaultId));
  if (replaceable) {
    await updateItem(replaceable.itemId, { username: replaceable.data.username || passkey.userName, passkey }, replaceable.accountId);
  } else {
    await saveNewItem(msg.vaultId, {
      type: 'login', title: msg.rpName || rpId, username: passkey.userName, password: '', url: origin, notes: '', passkey,
    });
  }
  const authData = buildAuthData(await sha256(rpId), FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT, buildAttestedCredentialData(credentialId, coseEc2Key(x, y)));
  return {
    ok: true, rpId, credentialId: credentialIdB64,
    clientDataJSON: clientDataFor('webauthn.create', msg.challenge, origin),
    attestationObject: b64urlEncode(buildAttestationObject(authData)),
    authenticatorData: b64urlEncode(authData),
    publicKey: b64urlEncode(await spkiFromPrivateJwk(privateKeyJwk)),
    publicKeyAlg: ALG_ES256, transports: ['internal', 'hybrid'],
  };
}

async function passkeyAssert(msg, sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { error: 'bad-origin' };
  if (!anyUnlocked()) return { locked: true };
  await ensureAllCachesPrimed();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };
  const item = findItemEntry(msg.itemId, msg.accountId);
  const pk = item?.data?.passkey;
  if (!pk || pk.rpId !== rpId) return { error: 'Passkey not found' };
  const clientDataJSON = clientDataFor('webauthn.get', msg.challenge, origin);
  const authData = buildAuthData(await sha256(rpId), FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS);
  const signature = await signAssertion(pk.privateKey, authData, await sha256(clientDataJSON));
  return {
    ok: true, credentialId: pk.credentialId, clientDataJSON,
    authenticatorData: b64urlEncode(authData), signature: b64urlEncode(signature), userHandle: pk.userHandle || null,
  };
}

// --- Badge & Context menus ---
async function updateBadgeForTab(tab) {
  if (!tab?.id) return;
  try {
    if (!anyUnlocked() || !tab.url || !/^https?:\/\//.test(tab.url) || isAnySesamoServer(tab.url)) {
      await chrome.action.setBadgeText({ tabId: tab.id, text: '' });
      return;
    }
    await ensureAllCachesPrimed();
    const count = matchItems(tab.url).length;
    await chrome.action.setBadgeText({ tabId: tab.id, text: count > 0 ? String(Math.min(count, 99)) : '' });
    const isOrange = serverMode?.theme !== 'light';
    await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: isOrange ? '#F16E00' : '#0D9373' });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId: tab.id, color: isOrange ? '#000000' : '#FFFFFF' });
    }
  } catch {}
}
async function updateActiveBadge() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab) await updateBadgeForTab(tab);
  } catch {}
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  await restoreSession();
  try { await updateBadgeForTab(await chrome.tabs.get(tabId)); } catch {}
});
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' || changeInfo.url) {
    await restoreSession();
    await updateBadgeForTab(tab);
  }
});

async function rebuildContextMenus() {
  try {
    await chrome.contextMenus.removeAll();
    const es = !(chrome.i18n?.getUILanguage?.() || 'es').toLowerCase().startsWith('en');
    chrome.contextMenus.create({ id: 'sesamo-root', title: 'Sésamo', contexts: ['editable', 'page'] });
    chrome.contextMenus.create({ id: 'sesamo-fill', parentId: 'sesamo-root', title: es ? 'Autocompletar en esta página' : 'Autofill this page', contexts: ['editable', 'page'] });
    chrome.contextMenus.create({ id: 'sesamo-gen', parentId: 'sesamo-root', title: es ? 'Generar contraseña segura' : 'Generate strong password', contexts: ['editable'] });
    if (anyUnlocked()) {
      chrome.contextMenus.create({ id: 'sesamo-lock', parentId: 'sesamo-root', title: es ? 'Bloquear todo' : 'Lock all', contexts: ['editable', 'page'] });
    }
  } catch {}
}

async function computeTotpIfConfigured(data) {
  const cfg = extractTotpConfig(data);
  if (!cfg) return null;
  try { return (await generateTOTP(cfg.secret, { period: cfg.period, digits: cfg.digits })).code; } catch { return null; }
}

async function quickAutofillTab(tab) {
  if (!tab?.id || !tab.url || isAnySesamoServer(tab.url)) return;
  if (!anyUnlocked()) { try { await chrome.action.openPopup(); } catch {} return; }
  await ensureAllCachesPrimed();
  const matches = matchItems(tab.url);
  if (matches.length === 1) {
    const item = matches[0];
    const totp = settings.autoCopyTotp ? await computeTotpIfConfigured(item.data) : null;
    await chrome.tabs.sendMessage(tab.id, {
      type: 'fill', username: item.data.username || '', password: item.data.password || '',
      totp, clipboardClearSeconds: settings.clipboardClearSeconds,
    }).catch(() => {});
    reportAudit(item.accountId, 'item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'password' });
    touchActivity();
  } else {
    try { await chrome.action.openPopup(); } catch {
      chrome.tabs.sendMessage(tab.id, { type: 'openDropdown' }).catch(() => {});
    }
  }
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  await restoreSession();
  if (info.menuItemId === 'sesamo-fill') await quickAutofillTab(tab);
  else if (info.menuItemId === 'sesamo-gen' && tab?.id) {
    chrome.tabs.sendMessage(tab.id, { type: 'insertGenerated', password: generatePassword({ length: 20 }) }).catch(() => {});
  } else if (info.menuItemId === 'sesamo-lock') await lockAll();
});
chrome.commands.onCommand.addListener(async command => {
  await restoreSession();
  if (command === 'autofill') {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await quickAutofillTab(tab);
  }
});
chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name === AUTOLOCK_ALARM) { await restoreSession(); await lockAll(); }
});
chrome.runtime.onInstalled.addListener(() => { rebuildContextMenus(); });

// --- Message handler ---
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender).then(sendResponse).catch(e => sendResponse({ error: e.message }));
  return true;
});

async function handleMessage(msg, sender) {
  await restoreSession();
  const fromPopup = isExtensionPage(sender);

  switch (msg.type) {
    case 'login':
      if (!fromPopup) return { error: 'Forbidden' };
      return loginSRP(msg.email, msg.password);

    case 'linkCode':
      if (!fromPopup) return { error: 'Forbidden' };
      return linkWithCode(msg.code, msg.password, msg.serverUrl);

    case 'switchAccount':
      if (!fromPopup) return { error: 'Forbidden' };
      if (msg.accountId === ALL_ACCOUNTS || findAccount(msg.accountId)) {
        activeAccountId = msg.accountId;
        await persistAccounts();
        touchActivity();
      }
      return { ok: true };

    case 'lock':
      if (!fromPopup) return { error: 'Forbidden' };
      if (msg.accountId) await lockAccount(msg.accountId);
      else await lockAll();
      return { ok: true };

    case 'logout':
      if (!fromPopup) return { error: 'Forbidden' };
      await logoutAccount(msg.accountId);
      return { ok: true };

    case 'cancelPendingSSO':
      if (!fromPopup) return { error: 'Forbidden' };
      pendingSSO = null;
      await chrome.storage.session.remove('pendingSSO');
      return { ok: true };

    case 'getStatus': {
      if (!fromPopup) {
        return { loggedIn: anyUnlocked(), linked: accounts.length > 0, theme: serverMode?.theme || '' };
      }
      const focused = focusedAccount();
      return {
        loggedIn: isActiveUnlocked(),
        anyUnlocked: anyUnlocked(),
        linked: accounts.length > 0,
        activeAccountId,
        allAccountsId: ALL_ACCOUNTS,
        hasMultipleServers: new Set(accounts.map(a => a.serverUrl)).size > 1,
        accounts: accounts.map(a => ({
          id: a.id, email: a.email, displayName: a.displayName || '',
          serverUrl: a.serverUrl, host: hostOf(a.serverUrl),
          unlocked: isAccountUnlocked(a.id),
        })),
        email: focused?.email || pendingSSO?.email || null,
        serverUrl,
        theme: serverMode?.theme || '',
        pendingEmail: pendingSSO ? pendingSSO.email : null,
        pendingServer: pendingSSO ? pendingSSO.serverUrl : null,
        settings,
      };
    }

    case 'getPageInit': {
      const origin = senderOrigin(sender);
      return {
        passthrough: !!(origin && isAnySesamoServer(origin)),
        loggedIn: anyUnlocked(),
        theme: serverMode?.theme || 'orange',
        inlineAutofill: settings.inlineAutofill !== false,
        autoCopyTotp: settings.autoCopyTotp !== false,
        clipboardClearSeconds: settings.clipboardClearSeconds,
      };
    }

    case 'getMode':
      return { ...(await fetchServerMode(msg.force === true, msg.url || serverUrl) || {}), serverUrl };

    case 'setServerUrl':
      if (!fromPopup) return { error: 'Forbidden' };
      serverUrl = normalizeServerUrl(msg.url);
      serverMode = null;
      await chrome.storage.local.set({ serverUrl });
      await chrome.storage.local.remove('serverModeCache');
      return { ok: true, serverUrl };

    case 'updateSettings':
      if (!fromPopup) return { error: 'Forbidden' };
      settings = { ...settings, ...(msg.patch || {}) };
      await chrome.storage.local.set({ settings });
      await scheduleAutoLock();
      return { ok: true, settings };

    case 'ssoStart':
      if (!fromPopup) return { error: 'Forbidden' };
      return ssoStart(msg.provider);

    case 'ssoUnlock':
    case 'unlock':
      if (!fromPopup) return { error: 'Forbidden' };
      return unlockWithPassword(msg.password, msg.accountId);

    case 'openWeb': {
      const target = findAccount(msg.accountId)?.serverUrl || focusedAccount()?.serverUrl || serverUrl;
      await chrome.tabs.create({ url: target + (msg.path || '/app') });
      return { ok: true };
    }

    case 'getMatchingItems': {
      if (!anyUnlocked()) return { locked: true, items: [], cards: [] };
      await ensureAllCachesPrimed();
      const targetUrl = fromPopup ? msg.url : (sender.url || '');
      if (!targetUrl || isAnySesamoServer(targetUrl)) return { items: [], cards: [] };
      const items = matchItems(targetUrl);
      const cards = msg.includeCards ? cardItems().map(cardSummary) : [];
      return { items: fromPopup ? items : items.map(itemSummary), cards };
    }

    case 'getItemSecret': {
      if (!anyUnlocked()) return { error: 'Locked' };
      await ensureAllCachesPrimed();
      const item = findItemEntry(msg.itemId, msg.accountId);
      if (!item) return { error: 'Not found' };
      if (!fromPopup) {
        const pageUrl = sender.url || '';
        if (!pageUrl || !domainsMatchItem(pageUrl, item.data?.url || '')) return { error: 'Domain mismatch' };
      }
      const totp = (msg.wantTotp || settings.autoCopyTotp) ? await computeTotpIfConfigured(item.data) : null;
      reportAudit(item.accountId, 'item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'password' });
      touchActivity();
      return { username: item.data.username || '', password: item.data.password || '', totp };
    }

    case 'getCardSecret': {
      if (!anyUnlocked()) return { error: 'Locked' };
      if (!fromPopup) {
        const origin = senderOrigin(sender);
        if (!origin || isAnySesamoServer(origin)) return { error: 'Forbidden' };
      }
      await ensureAllCachesPrimed();
      const item = findItemEntry(msg.itemId, msg.accountId);
      if (!item || item.data?.type !== 'card') return { error: 'Not found' };
      reportAudit(item.accountId, 'item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'card_number' });
      touchActivity();
      const d = item.data;
      return { card_holder: d.card_holder || '', card_number: d.card_number || '', card_exp: d.card_exp || '', card_cvv: d.card_cvv || '' };
    }

    case 'getAllItems':
      if (!fromPopup) return { error: 'Forbidden' };
      if (!isActiveUnlocked()) return { locked: true, items: [] };
      await ensureAllCachesPrimed();
      touchActivity();
      return { items: visibleItemsForPopup() };

    case 'getVaults':
      if (!anyUnlocked()) return { vaults: [] };
      await ensureAllCachesPrimed();
      return { vaults: vaultsForScope(!fromPopup || msg.all === true) };

    case 'refreshItems':
      if (!fromPopup) return { error: 'Forbidden' };
      await refreshAllUnlocked();
      touchActivity();
      return { ok: true };

    case 'createItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return { ok: true, item: await saveNewItem(msg.vaultId, msg.data, msg.accountId) };

    case 'updateItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return { ok: true, item: await updateItem(msg.itemId, msg.data, msg.accountId) };

    case 'integrationList':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return listIntegrations(msg.accountId);

    case 'integrationCreate':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return { token: await createIntegration(msg) };

    case 'integrationRevoke':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      await integrationSession(msg.accountId).api('DELETE', `/api/integration-keys/${encodeURIComponent(msg.id)}`);
      return { ok: true };

    case 'deleteItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return deleteItem(msg.itemId, msg.accountId);

    case 'stagePendingSave': return stagePendingSave(msg, sender);
    case 'checkPendingSave': return checkPendingSave(sender);
    case 'commitPendingSave': return commitPendingSave(msg, sender);
    case 'dismissPendingSave': return dismissPendingSave(sender, { never: !!msg.never });

    case 'generatePassword':
      return {
        password: msg.mode === 'passphrase'
          ? generatePassphrase(msg.options || {})
          : generatePassword({ length: msg.length || 20, ...(msg.options || {}) }),
      };

    case 'audit':
      if (fromPopup && msg.action && msg.accountId) reportAudit(msg.accountId, msg.action, msg.extra || {});
      return { ok: true };

    case 'openPopup':
      try { await chrome.action.openPopup(); } catch {}
      return { ok: true };

    case 'passkeyCandidates': return passkeyCandidates(msg, sender);
    case 'passkeyRegister': return passkeyRegister(msg, sender);
    case 'passkeyAssert': return passkeyAssert(msg, sender);

    case 'fillCredentials': {
      if (!fromPopup) return { error: 'Forbidden' };
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab?.id) {
        let totp = null;
        if (msg.itemId && settings.autoCopyTotp) {
          await ensureAllCachesPrimed();
          const found = findItemEntry(msg.itemId, msg.accountId);
          if (found) totp = await computeTotpIfConfigured(found.data);
        }
        await chrome.tabs.sendMessage(tab.id, {
          type: 'fill', username: msg.username || '', password: msg.password || '',
          totp, clipboardClearSeconds: settings.clipboardClearSeconds,
        }).catch(() => {});
        touchActivity();
      }
      return { ok: true };
    }

    case 'fillCard': {
      if (!fromPopup) return { error: 'Forbidden' };
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab?.id) {
        await chrome.tabs.sendMessage(tab.id, { type: 'fillCard', card: msg.card }).catch(() => {});
        touchActivity();
      }
      return { ok: true };
    }

    default:
      return { error: 'Unknown message type' };
  }
}

restoreSession().then(() => rebuildContextMenus()).catch(() => {});
