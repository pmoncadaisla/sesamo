// ============================================================
// Sésamo — Registrable-domain (eTLD+1) matching
//
// Anti-phishing: saved logins are matched to the current page by
// their REGISTRABLE DOMAIN (eTLD+1), never by naive substring
// comparison. `evil-google.com`, `paypal.com.attacker.com` and
// `google.evil.com` do NOT match `google.com` / `paypal.com`.
//
// Pure ES module (works in MV3 service worker, popup, and Node).
// ============================================================

const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'co.jp',
  'co.kr',
  'com.au', 'net.au', 'org.au',
  'com.br',
  'com.mx',
  'co.nz',
  'co.za',
  'com.sg',
  'com.tr',
  'com.es', 'nom.es', 'org.es',
]);

function isIpAddress(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.startsWith('[') && host.endsWith(']')) return true;
  if (host.includes(':')) return true;
  return false;
}

export function registrableDomain(hostname) {
  if (!hostname || typeof hostname !== 'string') return '';
  let host = hostname.trim().toLowerCase();
  host = host.replace(/\.$/, '');
  host = host.replace(/^www\./, '');
  if (!host) return '';

  if (host === 'localhost') return host;
  if (isIpAddress(host)) return host;

  const labels = host.split('.');
  if (labels.length <= 2) return host;

  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_PART_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join('.');
  }
  return lastTwo;
}

export function hostnameOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return '';
  }
}

// Saved item URLs entered by the user may omit the scheme ("github.com").
// Retry with https:// ONLY for user-saved item URLs, never for page URLs.
export function hostnameOfItemUrl(itemUrl) {
  if (!itemUrl || typeof itemUrl !== 'string') return '';
  const trimmed = itemUrl.trim();
  if (!trimmed) return '';
  const strict = hostnameOf(trimmed);
  if (strict) return strict;
  if (trimmed.includes('://')) return '';
  return hostnameOf('https://' + trimmed);
}

// Strict: both URLs must parse and share the same registrable domain.
export function domainsMatch(urlA, urlB) {
  const hostA = hostnameOf(urlA);
  const hostB = hostnameOf(urlB);
  if (!hostA || !hostB) return false;
  const regA = registrableDomain(hostA);
  const regB = registrableDomain(hostB);
  if (!regA || !regB) return false;
  return regA === regB;
}

// Match a strict page URL against a user-saved item URL (tolerates missing scheme).
export function domainsMatchItem(pageUrl, itemUrl) {
  const hostPage = hostnameOf(pageUrl);
  const hostItem = hostnameOfItemUrl(itemUrl);
  if (!hostPage || !hostItem) return false;
  const regPage = registrableDomain(hostPage);
  const regItem = registrableDomain(hostItem);
  if (!regPage || !regItem) return false;
  return regPage === regItem;
}

// True when `pageUrl` points to the same Sésamo server as `serverUrl`
// (same protocol + port, treating bare apex and `www.` as equivalent so
// both opensesamo.com and www.opensesamo.com bypass extension injection).
export function sameServerOrigin(pageUrl, serverUrl) {
  try {
    const a = new URL(pageUrl);
    const b = new URL(serverUrl);
    if (a.protocol !== b.protocol || a.port !== b.port) return false;
    return a.hostname.replace(/^www\./i, '').toLowerCase() ===
      b.hostname.replace(/^www\./i, '').toLowerCase();
  } catch {
    return false;
  }
}

if (typeof self !== 'undefined') {
  self.MP_domain = { registrableDomain, domainsMatch, domainsMatchItem, sameServerOrigin, hostnameOf, hostnameOfItemUrl };
}
