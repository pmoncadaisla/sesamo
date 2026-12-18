// ============================================================
// Sésamo — RFC 6238 TOTP (dependency-free)
//
// Uses Web Crypto HMAC-SHA1/SHA-256/SHA-512, available in MV3
// service workers, popups, and Node v22.
// ============================================================

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(str) {
  if (typeof str !== 'string') return new Uint8Array(0);
  const clean = str.toUpperCase().replace(/[=\s-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function counterBytes(counter) {
  const buf = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    buf[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  return buf;
}

export function parseTotpInput(raw) {
  const s = (raw || '').trim();
  if (!s) return null;
  if (/^otpauth:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      const secret = (u.searchParams.get('secret') || '').trim();
      if (!secret) return null;
      const period = parseInt(u.searchParams.get('period'), 10);
      const digits = parseInt(u.searchParams.get('digits'), 10);
      return {
        secret,
        period: period > 0 ? period : 30,
        digits: digits >= 6 && digits <= 8 ? digits : 6,
      };
    } catch {
      return null;
    }
  }
  return { secret: s, period: 30, digits: 6 };
}

export function extractTotpConfig(data) {
  if (!data) return null;
  return parseTotpInput(data.totp_secret || data.totp || data.otpauth || '');
}

export async function generateTOTP(secret, { period = 30, digits = 6, t = Date.now() } = {}) {
  const parsed = typeof secret === 'string' && /^otpauth:\/\//i.test(secret.trim())
    ? parseTotpInput(secret)
    : { secret, period, digits };
  if (!parsed || !parsed.secret) throw new Error('Empty TOTP secret');

  const keyBytes = base32Decode(parsed.secret);
  if (!keyBytes.length) throw new Error('Invalid base32 TOTP secret');

  const step = parsed.period || period;
  const outDigits = parsed.digits || digits;
  const seconds = Math.floor(t / 1000);
  const counter = Math.floor(seconds / step);

  const key = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes(counter)));

  const offset = sig[sig.length - 1] & 0x0f;
  const bin =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);

  const code = String(bin % (10 ** outDigits)).padStart(outDigits, '0');
  const remaining = step - (seconds % step);
  return { code, remaining, period: step };
}

if (typeof self !== 'undefined') {
  self.MP_totp = { base32Decode, generateTOTP, parseTotpInput, extractTotpConfig };
}
