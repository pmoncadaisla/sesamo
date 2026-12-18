import test from 'node:test';
import assert from 'node:assert/strict';
import { generatePassword, generatePassphrase, passwordStrength } from './generator.js';
import { domainsMatchItem, sameServerOrigin } from './domain.js';
import { parseTotpInput, extractTotpConfig, generateTOTP } from './totp.js';

test('generatePassword: respects length and includes all selected classes', () => {
  for (let i = 0; i < 20; i++) {
    const pw = generatePassword({ length: 24, lower: true, upper: true, digits: true, symbols: true });
    assert.equal(pw.length, 24);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[^a-zA-Z0-9]/);
  }
});

test('generatePassword: excludeAmbiguous omits 0/O/l/1/I', () => {
  const pw = generatePassword({ length: 120, excludeAmbiguous: true });
  assert.doesNotMatch(pw, /[Il1O0o|`'"]/);
});

test('generatePassword: empty class selection falls back to lowercase', () => {
  const pw = generatePassword({ length: 16, lower: false, upper: false, digits: false, symbols: false });
  assert.equal(pw.length, 16);
  assert.match(pw, /^[a-z]+$/);
});

test('generatePassphrase: word count, separator, capitalize and number', () => {
  const phrase = generatePassphrase({ words: 6, separator: '.', capitalize: true, number: true });
  const parts = phrase.split('.');
  assert.equal(parts.length, 6);
  for (const p of parts) assert.match(p, /^[A-Z]/);
  assert.match(phrase, /\d/);
});

test('passwordStrength: distinguishes weak vs strong passwords', () => {
  assert.equal(passwordStrength('1234').score, 0);
  assert.ok(passwordStrength('aaaaaaaaaaaa').score <= 1);
  assert.ok(passwordStrength(generatePassword({ length: 24 })).score >= 4);
});

test('domainsMatchItem: tolerates saved scheme-less item URLs while staying fail-closed', () => {
  assert.equal(domainsMatchItem('https://app.github.com/login', 'github.com'), true);
  assert.equal(domainsMatchItem('https://evil-github.com/login', 'github.com'), false);
  assert.equal(domainsMatchItem('github.com/login', 'github.com'), false); // page URL must be strict
  assert.equal(domainsMatchItem('https://sub.example.com.es', 'example.com.es'), true);
});

test('sameServerOrigin: treats apex and www as equal, rejects different hosts', () => {
  assert.equal(sameServerOrigin('https://www.opensesamo.com/app', 'https://opensesamo.com'), true);
  assert.equal(sameServerOrigin('https://opensesamo.com/', 'https://www.opensesamo.com'), true);
  assert.equal(sameServerOrigin('http://opensesamo.com/', 'https://opensesamo.com'), false);
  assert.equal(sameServerOrigin('https://opensesamo.com.evil.com/', 'https://opensesamo.com'), false);
});

test('totp: parses otpauth:// URIs and computes valid codes', async () => {
  const uri = 'otpauth://totp/Example:alice@google.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&period=30&digits=8';
  const cfg = parseTotpInput(uri);
  assert.deepEqual(cfg, { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', period: 30, digits: 8 });
  assert.ok(extractTotpConfig({ totp_secret: uri }));
  const res = await generateTOTP(uri, { t: 59_000 });
  assert.equal(res.code, '94287082');
});
