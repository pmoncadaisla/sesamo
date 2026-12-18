// ============================================================
// Sésamo — Chrome Extension Background Service Worker (MV3)
//
// Zero-knowledge security invariants:
//  - Master password is NEVER stored anywhere.
//  - Derived AES key & RSA private key live in RAM + chrome.storage.session
//    (memory-only, wiped on lock / auto-lock / browser close).
//  - Persistent link (chrome.storage.local) holds ONLY the revocable
//    `mpd_...` device token, server URL, email and encrypted private key —
//    plus a ciphertext-only offline vault cache matching iOS/Android.
//  - Content scripts NEVER choose the origin/URL: all matching, secret
//    retrieval, save staging and WebAuthn calls use `sender.url` /
//    `sender.origin`. Matching lists return metadata only; secrets are
//    released only on explicit user fill for a matching domain.
// ============================================================

import { domainsMatch, domainsMatchItem, registrableDomain, sameServerOrigin } from './domain.js';
import { generatePassword, generatePassphrase } from './generator.js';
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
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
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
  c.set(iv);
  c.set(new Uint8Array(ct), iv.length);
  return bytesToBase64(c);
}
async function decryptData(key, encoded) {
  const c = Uint8Array.from(atob(encoded), x => x.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: c.slice(0, 12) }, key, c.slice(12));
  return new TextDecoder().decode(pt);
}
async function exportKey(key) {
  return bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('raw', key)));
}
async function importKey(b64) {
  const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function decryptPrivateKey(encKey, encrypted) {
  const jwk = JSON.parse(await decryptData(encKey, encrypted));
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
}
async function decryptWithPrivateKey(privKey, encoded) {
  const ct = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
  const pt = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privKey, ct);
  return new TextDecoder().decode(pt);
}
async function importVaultKey(b64) {
  const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function exportRsaKey(rsaKey) {
  return JSON.stringify(await crypto.subtle.exportKey('jwk', rsaKey));
}
async function importRsaKey(jwkStr) {
  return crypto.subtle.importKey('jwk', JSON.parse(jwkStr), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
}

// --- Constants & State ---
const DEFAULT_SERVER_URL = 'https://opensesamo.com';
const LEGACY_SERVER_URL = 'https://maspassword-113854647415.europe-southwest1.run.app';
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
let linkedAccount = null; // { serverUrl, email, displayName, token, deviceId, encryptedPrivateKey } (in storage.local)
let token = null;         // active bearer (device token or fallback session JWT)
let encKey = null;        // derived AES-256-GCM key (RAM + storage.session only)
let privateKey = null;    // RSA-OAEP private key (RAM + storage.session only)
let vaultsCache = [];     // raw vault metadata + decrypted `name`
let vaultKeyCache = {};   // vaultId -> CryptoKey
let allItemsCache = [];   // [{ vaultId, vaultName, itemId, version, data }]
let cachePrimed = false;
let pendingSSO = null;    // { token, email, displayName, encryptedPrivateKey }
let serverMode = null;    // { url, theme, providers, passwordLogin, serverVersion, at }
let settings = { ...DEFAULT_SETTINGS };

function isUnlocked() { return !!token && !!encKey; }
function isLinked() { return !!(linkedAccount && linkedAccount.token && linkedAccount.email); }

function normalizeServerUrl(raw) {
  let u = (raw || '').trim();
  if (!u) return DEFAULT_SERVER_URL;
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  u = u.replace(/\/+$/, '');
  if (u === LEGACY_SERVER_URL) return DEFAULT_SERVER_URL;
  return u;
}

async function deviceLabel() {
  try {
    const info = await chrome.runtime.getPlatformInfo();
    const osMap = { mac: 'macOS', win: 'Windows', linux: 'Linux', cros: 'ChromeOS', android: 'Android' };
    return `Chrome (${osMap[info.os] || info.os})`;
  } catch {
    return 'Chrome';
  }
}

// --- Persistence ---
async function saveSession() {
  const data = { token };
  if (encKey) data.encKeyB64 = await exportKey(encKey);
  if (privateKey) data.privateKeyJwk = await exportRsaKey(privateKey);
  await chrome.storage.session.set(data);
  await scheduleAutoLock();
}

async function saveLinkedAccount(acc) {
  linkedAccount = acc;
  if (acc) {
    serverUrl = normalizeServerUrl(acc.serverUrl);
    await chrome.storage.local.set({ linkedAccount: acc, serverUrl });
  } else {
    await chrome.storage.local.remove(['linkedAccount', 'vaultCache']);
  }
}

async function restoreSession() {
  const local = await chrome.storage.local.get(['serverUrl', 'linkedAccount', 'settings', 'serverModeCache']);
  const migrated = normalizeServerUrl(local.serverUrl || local.linkedAccount?.serverUrl || DEFAULT_SERVER_URL);
  serverUrl = migrated;
  if (local.serverUrl === LEGACY_SERVER_URL) {
    await chrome.storage.local.set({ serverUrl: DEFAULT_SERVER_URL });
  }
  if (local.linkedAccount) {
    linkedAccount = local.linkedAccount;
    if (linkedAccount.serverUrl === LEGACY_SERVER_URL) {
      linkedAccount.serverUrl = DEFAULT_SERVER_URL;
      await chrome.storage.local.set({ linkedAccount });
    }
  }
  if (local.settings) {
    settings = { ...DEFAULT_SETTINGS, ...local.settings };
  }
  if (!serverMode && local.serverModeCache?.url === serverUrl) {
    serverMode = local.serverModeCache;
  }

  const sess = await chrome.storage.session.get(['token', 'encKeyB64', 'privateKeyJwk', 'pendingSSO']);
  token = sess.token || linkedAccount?.token || null;
  if (sess.encKeyB64 && !encKey) encKey = await importKey(sess.encKeyB64);
  if (sess.privateKeyJwk && !privateKey) privateKey = await importRsaKey(sess.privateKeyJwk);
  if (!pendingSSO && sess.pendingSSO) pendingSSO = sess.pendingSSO;
}

async function scheduleAutoLock() {
  await chrome.alarms.clear(AUTOLOCK_ALARM);
  const mins = Number(settings.autoLockMinutes);
  if (isUnlocked() && mins > 0) {
    await chrome.alarms.create(AUTOLOCK_ALARM, { delayInMinutes: mins });
  }
}

function touchActivity() {
  if (isUnlocked()) scheduleAutoLock().catch(() => {});
}

// --- API ---
async function api(method, path, body, { bearer, baseUrl } = {}) {
  const auth = bearer !== undefined ? bearer : token;
  const base = baseUrl || serverUrl;
  const opts = { method, headers: { Accept: 'application/json' } };
  if (auth) opts.headers['Authorization'] = 'Bearer ' + auth;
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(base + path, opts);
  const data = res.status !== 204 ? await res.json().catch(() => null) : null;
  if (res.status === 401 && auth) {
    if (linkedAccount && auth === linkedAccount.token) {
      // Device token revoked on server: unlink fully so the user re-authenticates.
      await logout({ skipRevoke: true });
    } else {
      await lock();
    }
    throw new Error('session expired');
  }
  if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);
  return data;
}

function reportAudit(action, extra = {}) {
  if (!token) return;
  api('POST', '/api/audit', { action, ...extra }).catch(() => {});
}

// --- Server mode ---
async function fetchServerMode(force = false) {
  if (!force && serverMode && serverMode.url === serverUrl && Date.now() - serverMode.at < MODE_TTL_MS) {
    return serverMode;
  }
  try {
    const res = await fetch(serverUrl + '/auth/mode', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const m = await res.json();
    serverMode = {
      url: serverUrl,
      theme: m.default_theme || '',
      providers: m.sso_providers || [],
      passwordLogin: m.password_login !== false,
      serverVersion: m.version || '',
      at: Date.now(),
    };
    await chrome.storage.local.set({ serverModeCache: serverMode });
  } catch { /* keep cached or null */ }
  return serverMode;
}

// --- Vault cache (ciphertext-only in chrome.storage.local) ---
async function getVaultDecryptionKey(vault, wrappedKeyOverride) {
  if (!vault.team_id) return encKey;
  if (vaultKeyCache[vault.id]) return vaultKeyCache[vault.id];
  if (!privateKey) return null;
  let encVaultKey = wrappedKeyOverride || vault.encrypted_vault_key;
  if (!encVaultKey) {
    const resp = await api('GET', `/api/vaults/${vault.id}/key`);
    encVaultKey = resp.encrypted_vault_key;
  }
  const b64 = await decryptWithPrivateKey(privateKey, encVaultKey);
  const key = await importVaultKey(b64);
  vaultKeyCache[vault.id] = key;
  return key;
}

async function hydrateFromEncryptedCache(cache) {
  if (!cache || !encKey) return false;
  vaultKeyCache = {};
  vaultsCache = [];
  allItemsCache = [];
  const namesById = {};
  for (const v of cache.vaults || []) {
    try {
      const key = await getVaultDecryptionKey(v, v.encrypted_vault_key);
      if (!key) continue;
      let name = 'Bóveda';
      try { name = await decryptData(key, v.name_encrypted); } catch {}
      namesById[v.id] = name;
      vaultsCache.push({ id: v.id, name_encrypted: v.name_encrypted, team_id: v.team_id || null, name });
    } catch {}
  }
  for (const item of cache.items || []) {
    const ownerVault = vaultsCache.find(v => v.id === item.vault_id);
    if (!ownerVault) continue;
    const key = ownerVault.team_id ? vaultKeyCache[item.vault_id] : encKey;
    if (!key) continue;
    try {
      const data = JSON.parse(await decryptData(key, item.data_encrypted));
      allItemsCache.push({
        vaultId: item.vault_id,
        vaultName: namesById[item.vault_id] || '',
        itemId: item.id,
        version: item.version || 1,
        data,
      });
    } catch {}
  }
  sortItems();
  cachePrimed = true;
  await updateActiveBadge();
  return true;
}

function sortItems() {
  allItemsCache.sort((a, b) => {
    const fa = a.data?.favorite ? 1 : 0;
    const fb = b.data?.favorite ? 1 : 0;
    if (fa !== fb) return fb - fa;
    return (a.data?.title || '').localeCompare(b.data?.title || '', undefined, { sensitivity: 'base' });
  });
}

async function refreshAllItems() {
  if (!isUnlocked()) return;
  const rawVaults = (await api('GET', '/api/vaults')) || [];
  const cachedVaults = [];
  const cachedItems = [];
  const nextVaults = [];
  const nextItems = [];
  vaultKeyCache = {};

  for (const vault of rawVaults) {
    let wrappedKey = null;
    let key;
    try {
      if (vault.team_id) {
        const resp = await api('GET', `/api/vaults/${vault.id}/key`);
        wrappedKey = resp.encrypted_vault_key;
        key = await getVaultDecryptionKey(vault, wrappedKey);
      } else {
        key = encKey;
      }
    } catch { continue; }
    if (!key) continue;

    let name = 'Bóveda';
    try { name = await decryptData(key, vault.name_encrypted); } catch {}
    nextVaults.push({ id: vault.id, name_encrypted: vault.name_encrypted, team_id: vault.team_id || null, name });
    cachedVaults.push({ id: vault.id, name_encrypted: vault.name_encrypted, team_id: vault.team_id || null, encrypted_vault_key: wrappedKey });

    const items = (await api('GET', `/api/vaults/${vault.id}/items`)) || [];
    for (const item of items) {
      cachedItems.push({ id: item.id, vault_id: vault.id, data_encrypted: item.data_encrypted, version: item.version || 1 });
      try {
        const data = JSON.parse(await decryptData(key, item.data_encrypted));
        nextItems.push({ vaultId: vault.id, vaultName: name, itemId: item.id, version: item.version || 1, data });
      } catch {}
    }
  }

  vaultsCache = nextVaults;
  allItemsCache = nextItems;
  sortItems();
  cachePrimed = true;

  await chrome.storage.local.set({
    vaultCache: {
      fetchedAt: Date.now(),
      email: linkedAccount?.email || '',
      encryptedPrivateKey: linkedAccount?.encryptedPrivateKey || '',
      vaults: cachedVaults,
      items: cachedItems,
    },
  });
  await updateActiveBadge();
  await rebuildContextMenus();
}

async function ensureItemsCache() {
  if (!isUnlocked() || cachePrimed) return;
  const { vaultCache } = await chrome.storage.local.get('vaultCache');
  if (vaultCache) {
    await hydrateFromEncryptedCache(vaultCache);
    // Refresh in background if older than 2 minutes.
    if (Date.now() - (vaultCache.fetchedAt || 0) > 120000) {
      refreshAllItems().catch(() => {});
    }
  } else {
    await refreshAllItems();
  }
}

// --- Mint persistent device token so session doesn't expire every hour ---
async function mintDeviceToken(bearerJwt, baseUrl) {
  try {
    const name = await deviceLabel();
    const dev = await api('POST', '/api/devices', { name }, { bearer: bearerJwt, baseUrl });
    if (dev?.token) return { deviceId: dev.id, token: dev.token };
  } catch { /* older server without device tokens: stay on JWT */ }
  return null;
}

// --- Auth ---
async function ssoStart(providerId) {
  const redirectUri = chrome.identity.getRedirectURL('sso');
  const startUrl = serverUrl + '/auth/sso/' + encodeURIComponent(providerId) +
    '/start?ext_redirect=' + encodeURIComponent(redirectUri);
  const finalUrl = await chrome.identity.launchWebAuthFlow({ url: startUrl, interactive: true });
  const m = /#sso=([^&]+)/.exec(finalUrl || '');
  if (!m) return { cancelled: true };
  const ssoToken = decodeURIComponent(m[1]);

  const session = await api('GET', '/api/auth/session', undefined, { bearer: ssoToken });
  if (!session.encryption_setup) {
    return { needsSetup: true, email: session.email };
  }
  const activeJwt = session.token || ssoToken;
  const minted = await mintDeviceToken(activeJwt, serverUrl);
  pendingSSO = {
    token: minted?.token || activeJwt,
    deviceId: minted?.deviceId || null,
    isDeviceToken: !!minted,
    email: session.email,
    displayName: session.display_name || '',
    encryptedPrivateKey: session.encrypted_private_key,
  };
  await chrome.storage.session.set({ pendingSSO });
  return { email: session.email };
}

async function unlockWithPassword(password) {
  // Works for: (1) pending SSO login, or (2) already-linked locked extension.
  if (pendingSSO) {
    const key = await deriveKey(password, pendingSSO.email);
    let priv;
    try { priv = await decryptPrivateKey(key, pendingSSO.encryptedPrivateKey); }
    catch { return { wrongPassword: true }; }

    token = pendingSSO.token;
    encKey = key;
    privateKey = priv;
    if (pendingSSO.isDeviceToken) {
      await saveLinkedAccount({
        serverUrl,
        email: pendingSSO.email,
        displayName: pendingSSO.displayName,
        token: pendingSSO.token,
        deviceId: pendingSSO.deviceId,
        encryptedPrivateKey: pendingSSO.encryptedPrivateKey,
      });
    }
    pendingSSO = null;
    await chrome.storage.session.remove('pendingSSO');
    await saveSession();
    await refreshAllItems();
    return { ok: true };
  }

  if (!isLinked()) return { error: 'No linked account' };
  let encPriv = linkedAccount.encryptedPrivateKey;
  let email = linkedAccount.email;
  let onlineSession = null;
  if (!encPriv) {
    onlineSession = await api('GET', '/api/auth/session', undefined, { bearer: linkedAccount.token });
    encPriv = onlineSession.encrypted_private_key;
    email = onlineSession.email || email;
  }
  const key = await deriveKey(password, email);
  let priv;
  try { priv = await decryptPrivateKey(key, encPriv); }
  catch { return { wrongPassword: true }; }

  token = linkedAccount.token;
  encKey = key;
  privateKey = priv;
  if (onlineSession && onlineSession.encrypted_private_key !== linkedAccount.encryptedPrivateKey) {
    await saveLinkedAccount({ ...linkedAccount, email, encryptedPrivateKey: encPriv });
  }
  await saveSession();

  const { vaultCache } = await chrome.storage.local.get('vaultCache');
  if (vaultCache) {
    await hydrateFromEncryptedCache(vaultCache);
    refreshAllItems().catch(() => {});
  } else {
    await refreshAllItems();
  }
  return { ok: true };
}

async function loginSRP(email, password) {
  const client = srpLogin(email, password);
  const step1 = await api('POST', '/auth/login/step1', { email, client_public: client.credentials }, { bearer: null });
  const result = client.generate(step1.server_public);
  const step2 = await api('POST', '/auth/login/step2', { session_id: step1.session_id, client_proof: result.proof }, { bearer: null });
  if (!result.verify(step2.server_proof)) throw new Error('Server verification failed');

  const key = await deriveKey(password, email);
  let priv = null;
  if (step2.encrypted_private_key) {
    priv = await decryptPrivateKey(key, step2.encrypted_private_key);
  }
  const minted = await mintDeviceToken(step2.token, serverUrl);
  token = minted?.token || step2.token;
  encKey = key;
  privateKey = priv;
  if (minted && step2.encrypted_private_key) {
    await saveLinkedAccount({
      serverUrl,
      email,
      displayName: '',
      token: minted.token,
      deviceId: minted.deviceId,
      encryptedPrivateKey: step2.encrypted_private_key,
    });
  }
  await saveSession();
  await refreshAllItems();
  return { ok: true };
}

function parsePairingPayload(raw) {
  const compact = (raw || '').replace(/\s+/g, '');
  if (!compact) throw new Error('Empty code');
  if (/^mpd_[0-9a-f-]{36}_[A-Za-z0-9_-]+$/i.test(compact)) {
    return { token: compact, serverUrl: null };
  }
  let b64 = compact.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  const obj = JSON.parse(atob(b64));
  if (obj.v !== 1 || !obj.srv || !obj.tok) throw new Error('Invalid pairing code');
  return { serverUrl: normalizeServerUrl(obj.srv), email: obj.email || '', token: obj.tok };
}

async function linkWithCode(rawCode, password, fallbackServerUrl) {
  const parsed = parsePairingPayload(rawCode);
  const srv = normalizeServerUrl(parsed.serverUrl || fallbackServerUrl || serverUrl);
  const session = await api('GET', '/api/auth/session', undefined, { bearer: parsed.token, baseUrl: srv });
  if (!session.encryption_setup || !session.encrypted_private_key) {
    return { needsSetup: true, email: session.email };
  }
  const key = await deriveKey(password, session.email);
  let priv;
  try { priv = await decryptPrivateKey(key, session.encrypted_private_key); }
  catch { return { wrongPassword: true }; }

  serverUrl = srv;
  token = parsed.token;
  encKey = key;
  privateKey = priv;
  await saveLinkedAccount({
    serverUrl: srv,
    email: session.email,
    displayName: session.display_name || '',
    token: parsed.token,
    deviceId: null,
    encryptedPrivateKey: session.encrypted_private_key,
  });
  await saveSession();
  await fetchServerMode(true);
  await refreshAllItems();
  return { ok: true };
}

async function lock() {
  encKey = null;
  privateKey = null;
  vaultsCache = [];
  vaultKeyCache = {};
  allItemsCache = [];
  cachePrimed = false;
  pendingSSO = null;
  token = linkedAccount?.token || null;
  await chrome.alarms.clear(AUTOLOCK_ALARM);
  await chrome.storage.session.clear();
  await updateActiveBadge();
  await rebuildContextMenus();
}

async function logout({ skipRevoke = false } = {}) {
  if (!skipRevoke && linkedAccount?.deviceId && linkedAccount?.token) {
    try {
      await fetch(`${linkedAccount.serverUrl}/api/devices/${encodeURIComponent(linkedAccount.deviceId)}`, {
        method: 'DELETE',
        headers: { Authorization: 'Bearer ' + linkedAccount.token },
      });
    } catch { /* best effort */ }
  }
  await saveLinkedAccount(null);
  token = null;
  await lock();
}

// --- Matching ---
function matchItems(url) {
  if (!url || !isUnlocked()) return [];
  return allItemsCache.filter(item => {
    const type = item.data?.type || 'login';
    if (type !== 'login') return false;
    const itemUrl = item.data?.url || '';
    if (!itemUrl) return false;
    return domainsMatchItem(url, itemUrl);
  });
}

function cardItems() {
  if (!isUnlocked()) return [];
  return allItemsCache.filter(item => item.data?.type === 'card');
}

function itemSummary(item) {
  const d = item.data || {};
  return {
    itemId: item.itemId,
    vaultId: item.vaultId,
    vaultName: item.vaultName || '',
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
  const digits = (d.card_number || '').replace(/\D/g, '');
  return {
    itemId: item.itemId,
    title: d.title || d.card_brand || 'Tarjeta',
    cardHolder: d.card_holder || '',
    brand: d.card_brand || '',
    last4: digits.slice(-4),
    exp: d.card_exp || '',
  };
}

// --- CRUD ---
async function persistLocalCacheEntry(updater) {
  const { vaultCache } = await chrome.storage.local.get('vaultCache');
  if (!vaultCache) return;
  updater(vaultCache);
  vaultCache.fetchedAt = Date.now();
  await chrome.storage.local.set({ vaultCache });
}

async function saveNewItem(vaultId, data) {
  if (!isUnlocked()) throw new Error('Not unlocked');
  await ensureItemsCache();
  const vault = vaultsCache.find(v => v.id === vaultId) || vaultsCache.find(v => !v.team_id) || vaultsCache[0];
  if (!vault) throw new Error('Vault not found');
  const key = await getVaultDecryptionKey(vault);
  if (!key) throw new Error('Cannot decrypt vault key');
  const dataEnc = await encryptData(key, JSON.stringify(data));
  const created = await api('POST', `/api/vaults/${vault.id}/items`, { data_encrypted: dataEnc });
  const entry = {
    vaultId: vault.id,
    vaultName: vault.name,
    itemId: created?.id,
    version: created?.version || 1,
    data,
  };
  allItemsCache.push(entry);
  sortItems();
  await persistLocalCacheEntry(c => {
    c.items = [...(c.items || []), { id: entry.itemId, vault_id: vault.id, data_encrypted: dataEnc, version: entry.version }];
  });
  await updateActiveBadge();
  return entry;
}

async function updateItem(itemId, nextData) {
  if (!isUnlocked()) throw new Error('Not unlocked');
  await ensureItemsCache();
  const item = allItemsCache.find(i => i.itemId === itemId);
  if (!item) throw new Error('Item not found');
  const vault = vaultsCache.find(v => v.id === item.vaultId);
  if (!vault) throw new Error('Vault not found');
  const key = await getVaultDecryptionKey(vault);
  if (!key) throw new Error('Cannot decrypt vault key');
  const merged = { ...item.data, ...nextData };
  if ((merged.type || 'login') === 'login' && merged.password && merged.password !== item.data?.password) {
    merged.pwChangedAt = Date.now();
  }
  const dataEnc = await encryptData(key, JSON.stringify(merged));
  const updated = await api('PUT', `/api/vaults/${item.vaultId}/items/${itemId}`, {
    data_encrypted: dataEnc,
    version: item.version || 1,
  });
  item.data = merged;
  item.version = updated?.version ?? (item.version || 1) + 1;
  sortItems();
  await persistLocalCacheEntry(c => {
    const idx = (c.items || []).findIndex(x => x.id === itemId);
    if (idx >= 0) c.items[idx] = { ...c.items[idx], data_encrypted: dataEnc, version: item.version };
  });
  await updateActiveBadge();
  return item;
}

async function deleteItem(itemId) {
  if (!isUnlocked()) throw new Error('Not unlocked');
  await ensureItemsCache();
  const idx = allItemsCache.findIndex(i => i.itemId === itemId);
  if (idx < 0) throw new Error('Item not found');
  const item = allItemsCache[idx];
  await api('DELETE', `/api/vaults/${item.vaultId}/items/${itemId}`);
  allItemsCache.splice(idx, 1);
  await persistLocalCacheEntry(c => {
    c.items = (c.items || []).filter(x => x.id !== itemId);
  });
  await updateActiveBadge();
  return { ok: true };
}

// --- Pending save (credentials captured on submit) ---
async function getPendingSaves() {
  const { pendingSaves } = await chrome.storage.session.get('pendingSaves');
  return pendingSaves || {};
}
async function setPendingSaves(p) {
  await chrome.storage.session.set({ pendingSaves: p });
}

function isDomainNeverSave(url) {
  const reg = registrableDomain((() => { try { return new URL(url).hostname; } catch { return ''; } })());
  if (!reg) return false;
  return (settings.neverSaveDomains || []).includes(reg);
}

async function stagePendingSave(msg, sender) {
  const tabId = sender?.tab?.id;
  const origin = senderOrigin(sender);
  if (tabId == null || !origin || !isUnlocked()) return { ok: false };
  if (sameServerOrigin(origin, serverUrl) || isDomainNeverSave(origin)) return { ok: false };
  const username = (msg.username || '').trim();
  const password = msg.password || '';
  if (!password) return { ok: false };
  await ensureItemsCache();

  const pageUrl = sender.url || origin;
  const pending = await getPendingSaves();
  const matches = matchItems(pageUrl);
  if (matches.some(i => (i.data.username || '') === username && i.data.password === password)) {
    delete pending[tabId];
    await setPendingSaves(pending);
    return { ok: true, known: true };
  }
  const updatable = username
    ? matches.find(i => (i.data.username || '') === username && i.data.password !== password)
    : null;

  pending[tabId] = {
    username,
    password,
    url: origin,
    site: msg.site || registrableDomain(new URL(origin).hostname),
    at: Date.now(),
    kind: updatable ? 'update' : 'new',
    itemId: updatable?.itemId || null,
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
  if (Date.now() - p.at > PENDING_TTL_MS || !isUnlocked() || isDomainNeverSave(p.url)) {
    delete pending[tabId];
    await setPendingSaves(pending);
    return {};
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
  if (!isUnlocked()) return { error: 'Locked' };
  await ensureItemsCache();
  delete pending[tabId];
  await setPendingSaves(pending);

  if (p.kind === 'update' && p.itemId) {
    await updateItem(p.itemId, { password: p.password, pwChangedAt: Date.now() });
    return { ok: true, updated: true };
  }
  const vaultId = msg.vaultId || (vaultsCache.find(v => !v.team_id) || vaultsCache[0])?.id;
  if (!vaultId) return { error: 'No vault available' };
  await saveNewItem(vaultId, {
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

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const pending = await getPendingSaves();
  if (pending[tabId]) {
    delete pending[tabId];
    await setPendingSaves(pending);
  }
});

// --- Passkeys (WebAuthn provider) ---
function senderOrigin(sender) {
  try {
    const raw = sender?.origin && sender.origin !== 'null'
      ? sender.origin
      : (sender?.url ? new URL(sender.url).origin : '');
    if (!/^https?:\/\//.test(raw)) return null;
    return raw;
  } catch { return null; }
}

function isExtensionPage(sender) {
  return !!(sender?.url && sender.url.startsWith(chrome.runtime.getURL('')));
}

function passkeyItemsFor(rpId) {
  return allItemsCache.filter(it => it.data?.passkey?.rpId === rpId && it.data.passkey.privateKey);
}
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
  if (!isUnlocked()) return { locked: true, items: [] };
  await ensureItemsCache();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };
  let items = passkeyItemsFor(rpId);
  const allow = msg.allowCredentialIds || [];
  if (allow.length) items = items.filter(it => allow.includes(it.data.passkey.credentialId));
  return {
    rpId,
    items: items.map(it => ({
      itemId: it.itemId,
      title: it.data.title || rpId,
      userName: it.data.passkey.userName || it.data.username || '',
      credentialId: it.data.passkey.credentialId,
    })),
  };
}

async function passkeyRegister(msg, sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { error: 'bad-origin' };
  if (!isUnlocked()) return { locked: true };
  await ensureItemsCache();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };

  const existing = passkeyItemsFor(rpId);
  const excluded = msg.excludeCredentialIds || [];
  if (existing.some(it => excluded.includes(it.data.passkey.credentialId))) {
    return { excluded: true };
  }

  const { privateKeyJwk, x, y } = await generatePasskeyKeypair();
  const credentialId = randomCredentialId();
  const credentialIdB64 = b64urlEncode(credentialId);
  const passkey = {
    rpId,
    credentialId: credentialIdB64,
    userHandle: msg.userHandle || '',
    userName: msg.userName || '',
    userDisplayName: msg.userDisplayName || '',
    privateKey: privateKeyJwk,
    alg: ALG_ES256,
    createdAt: Date.now(),
  };

  const replaceable = existing.find(it => it.data.passkey.userHandle === passkey.userHandle);
  if (replaceable) {
    await updateItem(replaceable.itemId, {
      username: replaceable.data.username || passkey.userName,
      passkey,
    });
  } else {
    await saveNewItem(msg.vaultId, {
      type: 'login',
      title: msg.rpName || rpId,
      username: passkey.userName,
      password: '',
      url: origin,
      notes: '',
      passkey,
    });
  }

  const authData = buildAuthData(
    await sha256(rpId),
    FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT,
    buildAttestedCredentialData(credentialId, coseEc2Key(x, y))
  );
  return {
    ok: true,
    rpId,
    credentialId: credentialIdB64,
    clientDataJSON: clientDataFor('webauthn.create', msg.challenge, origin),
    attestationObject: b64urlEncode(buildAttestationObject(authData)),
    authenticatorData: b64urlEncode(authData),
    publicKey: b64urlEncode(await spkiFromPrivateJwk(privateKeyJwk)),
    publicKeyAlg: ALG_ES256,
    transports: ['internal', 'hybrid'],
  };
}

async function passkeyAssert(msg, sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { error: 'bad-origin' };
  if (!isUnlocked()) return { locked: true };
  await ensureItemsCache();
  const rpId = resolveRpId(origin, msg.rpId);
  if (!rpId) return { securityError: true };
  const item = allItemsCache.find(it => it.itemId === msg.itemId);
  const pk = item?.data?.passkey;
  if (!pk || pk.rpId !== rpId) return { error: 'Passkey not found' };
  const clientDataJSON = clientDataFor('webauthn.get', msg.challenge, origin);
  const authData = buildAuthData(await sha256(rpId), FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS);
  const signature = await signAssertion(pk.privateKey, authData, await sha256(clientDataJSON));
  return {
    ok: true,
    credentialId: pk.credentialId,
    clientDataJSON,
    authenticatorData: b64urlEncode(authData),
    signature: b64urlEncode(signature),
    userHandle: pk.userHandle || null,
  };
}

// --- Badge & Context menus ---
async function updateBadgeForTab(tab) {
  if (!tab?.id) return;
  try {
    if (!isUnlocked() || !tab.url || !/^https?:\/\//.test(tab.url) || sameServerOrigin(tab.url, serverUrl)) {
      await chrome.action.setBadgeText({ tabId: tab.id, text: '' });
      return;
    }
    await ensureItemsCache();
    const count = matchItems(tab.url).length;
    await chrome.action.setBadgeText({ tabId: tab.id, text: count > 0 ? String(Math.min(count, 99)) : '' });
    const isOrange = serverMode?.theme !== 'light';
    await chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: isOrange ? '#F16E00' : '#0D9373' });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId: tab.id, color: isOrange ? '#000000' : '#FFFFFF' });
    }
  } catch { /* tab closed */ }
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
    chrome.contextMenus.create({
      id: 'sesamo-root',
      title: 'Sésamo',
      contexts: ['editable', 'page'],
    });
    chrome.contextMenus.create({
      id: 'sesamo-fill',
      parentId: 'sesamo-root',
      title: es ? 'Autocompletar en esta página' : 'Autofill this page',
      contexts: ['editable', 'page'],
    });
    chrome.contextMenus.create({
      id: 'sesamo-gen',
      parentId: 'sesamo-root',
      title: es ? 'Generar contraseña segura' : 'Generate strong password',
      contexts: ['editable'],
    });
    if (isUnlocked()) {
      chrome.contextMenus.create({
        id: 'sesamo-lock',
        parentId: 'sesamo-root',
        title: es ? 'Bloquear bóveda' : 'Lock vault',
        contexts: ['editable', 'page'],
      });
    }
  } catch {}
}

async function computeTotpIfConfigured(data) {
  const cfg = extractTotpConfig(data);
  if (!cfg) return null;
  try {
    const res = await generateTOTP(cfg.secret, { period: cfg.period, digits: cfg.digits });
    return res.code;
  } catch { return null; }
}

async function quickAutofillTab(tab) {
  if (!tab?.id || !tab.url || sameServerOrigin(tab.url, serverUrl)) return;
  if (!isUnlocked()) {
    try { await chrome.action.openPopup(); } catch {}
    return;
  }
  await ensureItemsCache();
  const matches = matchItems(tab.url);
  if (matches.length === 1) {
    const item = matches[0];
    const totp = settings.autoCopyTotp ? await computeTotpIfConfigured(item.data) : null;
    await chrome.tabs.sendMessage(tab.id, {
      type: 'fill',
      username: item.data.username || '',
      password: item.data.password || '',
      totp,
      clipboardClearSeconds: settings.clipboardClearSeconds,
    }).catch(() => {});
    reportAudit('item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'password' });
    touchActivity();
  } else {
    try { await chrome.action.openPopup(); } catch {
      chrome.tabs.sendMessage(tab.id, { type: 'openDropdown' }).catch(() => {});
    }
  }
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  await restoreSession();
  if (info.menuItemId === 'sesamo-fill') {
    await quickAutofillTab(tab);
  } else if (info.menuItemId === 'sesamo-gen' && tab?.id) {
    const password = generatePassword({ length: 20 });
    chrome.tabs.sendMessage(tab.id, { type: 'insertGenerated', password }).catch(() => {});
  } else if (info.menuItemId === 'sesamo-lock') {
    await lock();
  }
});

chrome.commands.onCommand.addListener(async (command) => {
  await restoreSession();
  if (command === 'autofill') {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await quickAutofillTab(tab);
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === AUTOLOCK_ALARM) {
    await restoreSession();
    await lock();
  }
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

    case 'lock':
      if (!fromPopup) return { error: 'Forbidden' };
      await lock();
      return { ok: true };

    case 'logout':
      if (!fromPopup) return { error: 'Forbidden' };
      await logout();
      return { ok: true };

    case 'getStatus':
      if (!fromPopup) {
        return { loggedIn: isUnlocked(), linked: isLinked(), theme: serverMode?.theme || '' };
      }
      return {
        loggedIn: isUnlocked(),
        linked: isLinked(),
        email: linkedAccount?.email || pendingSSO?.email || null,
        displayName: linkedAccount?.displayName || '',
        serverUrl,
        theme: serverMode?.theme || '',
        pendingEmail: !isUnlocked() && pendingSSO ? pendingSSO.email : null,
        settings,
      };

    case 'getPageInit': {
      const origin = senderOrigin(sender);
      const passthrough = !!(origin && sameServerOrigin(origin, serverUrl));
      return {
        passthrough,
        loggedIn: isUnlocked(),
        theme: serverMode?.theme || 'orange',
        inlineAutofill: settings.inlineAutofill !== false,
        autoCopyTotp: settings.autoCopyTotp !== false,
        clipboardClearSeconds: settings.clipboardClearSeconds,
      };
    }

    case 'getMode':
      return { ...(await fetchServerMode(msg.force === true) || {}), serverUrl };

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
      return unlockWithPassword(msg.password);

    case 'openWeb':
      await chrome.tabs.create({ url: serverUrl + (msg.path || '/app') });
      return { ok: true };

    // Content script gets METADATA ONLY (no passwords) matched against sender.url.
    case 'getMatchingItems': {
      if (!isUnlocked()) return { locked: true, items: [], cards: [] };
      await ensureItemsCache();
      const targetUrl = fromPopup ? msg.url : (sender.url || '');
      if (!targetUrl || sameServerOrigin(targetUrl, serverUrl)) return { items: [], cards: [] };
      const items = matchItems(targetUrl);
      const cards = msg.includeCards ? cardItems().map(cardSummary) : [];
      return {
        items: fromPopup ? items : items.map(itemSummary),
        cards,
      };
    }

    // Release a single login's secret ONLY when requested by a matching frame (or popup).
    case 'getItemSecret': {
      if (!isUnlocked()) return { error: 'Locked' };
      await ensureItemsCache();
      const item = allItemsCache.find(i => i.itemId === msg.itemId);
      if (!item) return { error: 'Not found' };
      if (!fromPopup) {
        const pageUrl = sender.url || '';
        if (!pageUrl || !domainsMatchItem(pageUrl, item.data?.url || '')) {
          return { error: 'Domain mismatch' };
        }
      }
      const totp = (msg.wantTotp || settings.autoCopyTotp) ? await computeTotpIfConfigured(item.data) : null;
      reportAudit('item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'password' });
      touchActivity();
      return {
        username: item.data.username || '',
        password: item.data.password || '',
        totp,
      };
    }

    case 'getCardSecret': {
      if (!isUnlocked()) return { error: 'Locked' };
      if (!fromPopup) {
        const origin = senderOrigin(sender);
        if (!origin || sameServerOrigin(origin, serverUrl)) return { error: 'Forbidden' };
      }
      await ensureItemsCache();
      const item = allItemsCache.find(i => i.itemId === msg.itemId && i.data?.type === 'card');
      if (!item) return { error: 'Not found' };
      reportAudit('item.secret_viewed', { vault_id: item.vaultId, item_id: item.itemId, field: 'card_number' });
      touchActivity();
      const d = item.data;
      return {
        card_holder: d.card_holder || '',
        card_number: d.card_number || '',
        card_exp: d.card_exp || '',
        card_cvv: d.card_cvv || '',
      };
    }

    case 'getAllItems':
      if (!fromPopup) return { error: 'Forbidden' };
      if (!isUnlocked()) return { locked: true, items: [] };
      await ensureItemsCache();
      touchActivity();
      return { items: allItemsCache };

    case 'getVaults':
      if (!isUnlocked()) return { vaults: [] };
      await ensureItemsCache();
      return { vaults: vaultsCache.map(v => ({ id: v.id, name: v.name, team_id: v.team_id })) };

    case 'refreshItems':
      if (!fromPopup) return { error: 'Forbidden' };
      await refreshAllItems();
      touchActivity();
      return { ok: true, count: allItemsCache.length };

    case 'createItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return { ok: true, item: await saveNewItem(msg.vaultId, msg.data) };

    case 'updateItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return { ok: true, item: await updateItem(msg.itemId, msg.data) };

    case 'deleteItem':
      if (!fromPopup) return { error: 'Forbidden' };
      touchActivity();
      return deleteItem(msg.itemId);

    case 'stagePendingSave':
      return stagePendingSave(msg, sender);

    case 'checkPendingSave':
      return checkPendingSave(sender);

    case 'commitPendingSave':
      return commitPendingSave(msg, sender);

    case 'dismissPendingSave':
      return dismissPendingSave(sender, { never: !!msg.never });

    case 'generatePassword':
      return {
        password: msg.mode === 'passphrase'
          ? generatePassphrase(msg.options || {})
          : generatePassword({ length: msg.length || 20, ...(msg.options || {}) }),
      };

    case 'audit':
      if (fromPopup && msg.action) reportAudit(msg.action, msg.extra || {});
      return { ok: true };

    case 'openPopup':
      try { await chrome.action.openPopup(); } catch {}
      return { ok: true };

    case 'passkeyCandidates':
      return passkeyCandidates(msg, sender);

    case 'passkeyRegister':
      return passkeyRegister(msg, sender);

    case 'passkeyAssert':
      return passkeyAssert(msg, sender);

    case 'fillCredentials': {
      if (!fromPopup) return { error: 'Forbidden' };
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab?.id) {
        let totp = null;
        if (msg.itemId && settings.autoCopyTotp) {
          await ensureItemsCache();
          const found = allItemsCache.find(i => i.itemId === msg.itemId);
          if (found) totp = await computeTotpIfConfigured(found.data);
        }
        await chrome.tabs.sendMessage(tab.id, {
          type: 'fill',
          username: msg.username || '',
          password: msg.password || '',
          totp,
          clipboardClearSeconds: settings.clipboardClearSeconds,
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
