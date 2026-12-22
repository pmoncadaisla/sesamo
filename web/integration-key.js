// Integration keys: what a user creates so the sesamo CLI, the REST gateway or
// an MCP client can open some of their vaults.
//
// The key is one secret, "ssk_<uuid>_<base64url(32 bytes)>", generated here.
// HKDF splits it in two: the auth half identifies the key to the server, which
// stores only its hash; the encryption half wraps the granted vault keys and is
// never sent. pkg/sesamo/crypto.go is the reference; ios/, android/ and
// extension/ implement the same thing.
//
// extension/integration-key.js is a copy of this file (the extension has no
// build step); a test keeps both identical. No DOM and no globals: `api` is
// always (method, path, body) => Promise<json>.

const INFO_AUTH = 'sesamo:integration-key:auth:v1';
const INFO_ENC = 'sesamo:integration-key:enc:v1';
const REKEY_ATTEMPTS = 3;

const utf8 = (s) => new TextEncoder().encode(s);

function toBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
const fromBase64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toBase64Url = (bytes) => toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromBase64Url = (s) => fromBase64(s.replace(/-/g, '+').replace(/_/g, '/'));

async function encrypt(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8(plaintext)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toBase64(out);
}

async function decrypt(key, blob) {
  const raw = fromBase64(blob);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, key, raw.subarray(12));
  return new TextDecoder().decode(plain);
}

const importAes = (bytes) => crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

async function hkdf(secret, info) {
  const ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(info) }, ikm, 256));
}

/** Splits an integration key into its halves. */
export async function deriveIntegrationKey(token) {
  const m = /^ssk_([0-9a-f-]{36})_([A-Za-z0-9_-]{43})$/.exec(token);
  if (!m) throw new Error('invalid integration key');
  const secret = fromBase64Url(m[2]);
  const credential = `ssa_${m[1]}_${toBase64Url(await hkdf(secret, INFO_AUTH))}`;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(credential)));
  return {
    id: m[1],
    credential,
    authHash: [...digest].map((b) => b.toString(16).padStart(2, '0')).join(''),
    encKey: await importAes(await hkdf(secret, INFO_ENC)),
  };
}

export function generateIntegrationToken() {
  return `ssk_${crypto.randomUUID()}_${toBase64Url(crypto.getRandomValues(new Uint8Array(32)))}`;
}

/** Whether the vault is encrypted under a key of its own. */
export const usesOwnKey = (vault) => !!(vault.team_id || vault.has_own_key);

async function rsaUnwrap(privateKey, blob) {
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, fromBase64(blob)));
}

/** The vault's own key, as base64 of its 32 raw bytes. */
export async function fetchVaultKey(api, vaultId, privateKey) {
  const { encrypted_vault_key: wrapped } = await api('GET', `/api/vaults/${vaultId}/key`);
  return rsaUnwrap(privateKey, wrapped);
}

/**
 * Gives a personal vault its own key and returns it (base64). Everything is
 * re-encrypted here and swapped by the server in one transaction; if the vault
 * changes meanwhile the server refuses and this starts over.
 */
export async function rekeyVault({ api, vaultId, masterKey, privateKey, userId }) {
  const { public_key: publicJwk } = await api('GET', `/api/users/${userId}/public-key`);
  const publicKey = await crypto.subtle.importKey('jwk', JSON.parse(publicJwk), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);

  for (let attempt = 1; ; attempt++) {
    const current = await api('GET', `/api/vaults/${vaultId}/rekey`);
    const keyBytes = crypto.getRandomValues(new Uint8Array(32));
    const keyB64 = toBase64(keyBytes);
    const vaultKey = await importAes(keyBytes);
    const wrapped = toBase64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, utf8(keyB64))));
    // If the published key were not ours, the vault would be lost: prove we can
    // open what we are about to store before replacing anything.
    if (await rsaUnwrap(privateKey, wrapped) !== keyB64) throw new Error('public key mismatch');

    const move = async (blob) => encrypt(vaultKey, await decrypt(masterKey, blob));
    const items = [];
    for (const it of current.items) items.push({ id: it.id, version: it.version, data_encrypted: await move(it.data_encrypted) });
    const history = [];
    for (const h of current.history) {
      // An old version nobody can read any more stays as it was.
      history.push({ id: h.id, data_encrypted: await move(h.data_encrypted).catch(() => h.data_encrypted) });
    }
    try {
      await api('POST', `/api/vaults/${vaultId}/rekey`, {
        encrypted_vault_key: wrapped, name_encrypted: await move(current.name_encrypted), items, history,
      });
      return keyB64;
    } catch (e) {
      if (e.code !== 'VERSION_CONFLICT' || attempt === REKEY_ATTEMPTS) throw e;
    }
  }
}

/**
 * Creates an integration key for `vaults` and returns the secret, which is not
 * stored anywhere: whoever calls this must show it now or never.
 */
export async function createIntegrationKey({ api, name, access, expiresAt, vaults, masterKey, privateKey, userId }) {
  const token = generateIntegrationToken();
  const key = await deriveIntegrationKey(token);
  const grants = [];
  for (const v of vaults) {
    const vaultKey = usesOwnKey(v)
      ? await fetchVaultKey(api, v.id, privateKey)
      : await rekeyVault({ api, vaultId: v.id, masterKey, privateKey, userId });
    grants.push({ vault_id: v.id, encrypted_vault_key: await encrypt(key.encKey, vaultKey) });
  }
  await api('POST', '/api/integration-keys', {
    id: key.id, name, auth_hash: key.authHash, access, expires_at: expiresAt || null, vaults: grants,
  });
  return token;
}

/** expires_at for a lifetime in days; 0 or empty means it does not expire. */
export function expiryFromDays(days, now = Date.now()) {
  const n = Number(days);
  return n > 0 ? new Date(now + n * 86400000).toISOString() : null;
}

/** 'revoked' | 'expired' | 'active' */
export function keyStatus(key, now = Date.now()) {
  if (key.revoked_at) return 'revoked';
  if (key.expires_at && Date.parse(key.expires_at) <= now) return 'expired';
  return 'active';
}
