import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  deriveIntegrationKey, generateIntegrationToken, createIntegrationKey, rekeyVault, usesOwnKey, expiryFromDays, keyStatus,
} from '../integration-key.js';
import { deriveKey, encrypt, decrypt, generateKeyPair, encryptWithPublicKey, importVaultKey } from '../crypto.js';

// Same vector as pkg/sesamo/sesamo_test.go.
const VECTOR = 'ssk_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';

test('derives the same halves as the Go client', async () => {
  const k = await deriveIntegrationKey(VECTOR);
  assert.equal(k.credential, 'ssa_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_SomTtHYvJZ1tQKea7kugRncjmo2zF_wInII_-Peiu38');
  assert.equal(k.authHash, '6eda415816008399245ddf9bf4f19645d486fbf43c060b9be40454130ea009d2');
  const reference = await crypto.subtle.importKey('raw', Buffer.from('c7b9e67dc218a2411700b758fb2489f39ddfac45d1e97855b06a00661e8141ff', 'hex'), 'AES-GCM', false, ['encrypt']);
  assert.equal(await decrypt(k.encKey, await encrypt(reference, 'ok')), 'ok');
});

test('generated tokens are well formed; malformed ones are refused', async () => {
  const token = generateIntegrationToken();
  assert.match(token, /^ssk_[0-9a-f-]{36}_[A-Za-z0-9_-]{43}$/);
  await deriveIntegrationKey(token);
  await assert.rejects(deriveIntegrationKey(token.slice(0, -1)));
  await assert.rejects(deriveIntegrationKey(token.replace('ssk_', 'mpd_')));
});

// A server that keeps just enough state to exercise the client side.
async function fakeServer({ conflicts = 0 } = {}) {
  const masterKey = await deriveKey('pw', 'a@b.c');
  const pair = await generateKeyPair();
  const privateKey = await crypto.subtle.importKey('jwk', pair.privateKeyJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
  const s = {
    masterKey, privateKey, publicJwk: pair.publicKeyJwk, rekeyed: null, created: null, wrappedKey: null, conflicts,
    snapshot: {
      name_encrypted: await encrypt(masterKey, 'Personal'),
      items: [{ id: 'i1', version: 3, data_encrypted: await encrypt(masterKey, '{"title":"ñ"}') }],
      history: [{ id: 'h1', data_encrypted: await encrypt(masterKey, 'old') }, { id: 'h2', data_encrypted: 'bm90IGRlY3J5cHRhYmxl' }],
    },
  };
  s.api = async (method, path, body) => {
    if (path.endsWith('/public-key')) return { public_key: JSON.stringify(s.publicJwk) };
    if (method === 'GET' && path.endsWith('/rekey')) return s.snapshot;
    if (path.endsWith('/rekey')) {
      if (s.conflicts-- > 0) throw Object.assign(new Error('conflict'), { code: 'VERSION_CONFLICT' });
      s.rekeyed = body;
      return null;
    }
    if (path.endsWith('/key')) return { encrypted_vault_key: s.wrappedKey };
    if (path === '/api/integration-keys') { s.created = body; return {}; }
    throw new Error(`unexpected ${method} ${path}`);
  };
  return s;
}

test('rekey moves every ciphertext to the new key and keeps unreadable history', async () => {
  const s = await fakeServer({ conflicts: 1 });
  const key = await importVaultKey(await rekeyVault({ api: s.api, vaultId: 'v', masterKey: s.masterKey, privateKey: s.privateKey, userId: 'u' }));
  assert.equal(await decrypt(key, s.rekeyed.name_encrypted), 'Personal');
  assert.equal(await decrypt(key, s.rekeyed.items[0].data_encrypted), '{"title":"ñ"}');
  assert.equal(s.rekeyed.items[0].version, 3);
  assert.equal(await decrypt(key, s.rekeyed.history[0].data_encrypted), 'old');
  assert.equal(s.rekeyed.history[1].data_encrypted, 'bm90IGRlY3J5cHRhYmxl');
});

test('rekey replaces nothing when an item is unreadable, the key is not ours or conflicts persist', async () => {
  const args = (s) => ({ api: s.api, vaultId: 'v', masterKey: s.masterKey, privateKey: s.privateKey, userId: 'u' });
  const broken = await fakeServer();
  broken.snapshot.items[0].data_encrypted = 'bm90IGRlY3J5cHRhYmxl';
  await assert.rejects(rekeyVault(args(broken)));
  assert.equal(broken.rekeyed, null);

  const foreign = await fakeServer();
  foreign.publicJwk = (await generateKeyPair()).publicKeyJwk;
  await assert.rejects(rekeyVault(args(foreign)));
  assert.equal(foreign.rekeyed, null);

  const busy = await fakeServer({ conflicts: 99 });
  await assert.rejects(rekeyVault(args(busy)), { code: 'VERSION_CONFLICT' });
});

test('creating a key grants exactly the chosen vaults and tells the server no secret', async () => {
  const s = await fakeServer();
  const teamKey = Buffer.alloc(32, 7).toString('base64');
  s.wrappedKey = await encryptWithPublicKey(s.publicJwk, teamKey);
  const token = await createIntegrationKey({
    api: s.api, name: 'ci', access: 'read', expiresAt: null,
    vaults: [{ id: 'team', team_id: 't' }, { id: 'mine', team_id: null, has_own_key: false }],
    masterKey: s.masterKey, privateKey: s.privateKey, userId: 'u',
  });
  const k = await deriveIntegrationKey(token);
  assert.equal(s.created.id, k.id);
  assert.equal(s.created.auth_hash, k.authHash);
  assert.deepEqual(s.created.vaults.map((v) => v.vault_id), ['team', 'mine']);
  assert.equal(await decrypt(k.encKey, s.created.vaults[0].encrypted_vault_key), teamKey);
  const mine = await importVaultKey(await decrypt(k.encKey, s.created.vaults[1].encrypted_vault_key));
  assert.equal(await decrypt(mine, s.rekeyed.name_encrypted), 'Personal');
  const sent = JSON.stringify(s.created);
  assert.ok(!sent.includes(token.slice(41)) && !sent.includes(k.credential) && !sent.includes(teamKey));
});

test('helpers', () => {
  assert.equal(usesOwnKey({ team_id: null, has_own_key: false }), false);
  assert.equal(usesOwnKey({ team_id: null, has_own_key: true }), true);
  assert.equal(usesOwnKey({ team_id: 't' }), true);
  assert.equal(expiryFromDays('0'), null);
  assert.equal(expiryFromDays('30', 0), '1970-01-31T00:00:00.000Z');
  assert.equal(keyStatus({ revoked_at: 'x', expires_at: null }), 'revoked');
  assert.equal(keyStatus({ expires_at: '1970-01-01T00:00:01Z' }, 1000), 'expired');
  assert.equal(keyStatus({ expires_at: '1970-01-01T00:00:01Z' }, 999), 'active');
});

test('the extension ships the same module', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
  assert.equal(read('../../extension/integration-key.js'), read('../integration-key.js'));
});
