import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KINDS, ITEM_KINDS, GROUPS, itemKind, kindOf, searchKinds, detectKind, parseParts, formatParts, summarize } from '../fieldkinds.js';
import { ICON_NAMES } from '../icons.js';

const shared = JSON.parse(readFileSync(new URL('../../testdata/field-kinds.json', import.meta.url), 'utf8'));

test('the kinds are the shared list, each with a group, an icon and a name', () => {
  assert.deepEqual(KINDS.map((k) => k.id), shared.kinds);
  assert.deepEqual(ITEM_KINDS.map((k) => k.id), shared.itemTypes);
  assert.equal(itemKind('api_token').id, 'api_token');
  assert.equal(itemKind('login') || itemKind('email') || itemKind(undefined), undefined);
  for (const k of KINDS) {
    assert.ok(GROUPS[k.group], k.id);
    assert.ok(ICON_NAMES.includes(k.icon), `${k.id}: icon ${k.icon}`);
    for (const l of ['es', 'en', 'fr']) assert.ok(k.label[l], `${k.id}: ${l}`);
  }
});

test('detects the shared samples', () => {
  for (const { value, kind } of shared.detect) assert.equal(detectKind(value.join('')), kind, value.join(''));
});

test('fields without a kind, or with an unknown one, fall back by visibility', () => {
  assert.equal(kindOf({ value: 'x' }).id, 'text');
  assert.equal(kindOf({ value: 'x', hidden: true }).id, 'password');
  assert.equal(kindOf({ value: 'x', kind: 'from_the_future', hidden: true }).id, 'password');
});

test('the picker starts short and finds the rest by any language or accent', () => {
  assert.ok(searchKinds('').length <= 8);
  assert.deepEqual(searchKinds('google service').map((k) => k.id), ['gcp_service_account']);
  assert.ok(searchKinds('contrasena').some((k) => k.id === 'password'));
  assert.ok(searchKinds('amazon').some((k) => k.id === 'aws_credentials'));
  assert.deepEqual(searchKinds('zzz'), []);
  assert.deepEqual(searchKinds('correo', ITEM_KINDS), []);
});

test('parts survive a round trip, in the native format', () => {
  const aws = parseParts('aws_credentials', 'export AWS_ACCESS_KEY_ID=a\nexport AWS_SECRET_ACCESS_KEY="b"');
  assert.equal(formatParts('aws_credentials', { ...aws, region: 'eu-west-1' }),
    '[default]\naws_access_key_id = a\naws_secret_access_key = b\nregion = eu-west-1\n');
  assert.equal(parseParts('aws_credentials', '[p]\naws_access_key_id=a\naws_secret_access_key=b').profile, 'p');

  const azure = formatParts('azure_credentials', parseParts('azure_credentials', '{"appId":"a","displayName":"ci","password":"p","tenant":"t"}'));
  assert.deepEqual(JSON.parse(azure), { displayName: 'ci', clientId: 'a', clientSecret: 'p', tenantId: 't' });

  const wifi = { ssid: 'a;b:c\\d', password: 'p,"q', security: 'WPA' };
  assert.deepEqual(parseParts('wifi', formatParts('wifi', wifi)), wifi);

  assert.equal(formatParts('wifi', {}), '');
  assert.equal(parseParts('aws_credentials', 'free text'), null);
});

test('summaries identify without revealing', () => {
  const sample = (kind) => shared.detect.find((d) => d.kind === kind).value.join('');
  assert.deepEqual(summarize('gcp_service_account', sample('gcp_service_account')).map(([n]) => n), ['client_email', 'project_id', 'private_key_id']);
  assert.deepEqual(summarize('connection_string', sample('connection_string')), [['host', 'db.example.com:5432'], ['database', 'main']]);
  assert.deepEqual(summarize('kubeconfig', sample('kubeconfig')), [['server', 'https://k8s.example.com'], ['current-context', 'demo']]);
  assert.deepEqual(summarize('jwt', sample('jwt')), [['iss', 'https://issuer.example'], ['exp', '2027-01-15 08:00 UTC']]);
  assert.deepEqual(summarize('jwt', 'broken'), []);
});
