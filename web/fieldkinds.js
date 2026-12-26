// fieldkinds.js — the kinds a custom field can have, and how to recognise one
// from a pasted value.
//
// A kind is only a hint stored next to the value ({label, value, hidden, kind})
// inside the encrypted blob. Clients that do not know it still show the label
// and the value, so every kind must keep a value that reads well on its own.
// Files are the exception that proves it: the bytes live in `attachments` and
// the value is the name of the attachment.
//
// Mirrored in ios/MasPasswordCore/Sources/MasPasswordCore/FieldKinds.swift and,
// for the list of ids, in pkg/sesamo/kinds.go. testdata/field-kinds.json is
// what keeps the three in step.

const L = (es, en, fr) => ({ es, en, fr });

export const GROUPS = {
  basic: L('Básicos', 'Basic', 'Basiques'),
  files: L('Ficheros', 'Files', 'Fichiers'),
  cloud: L('Nube', 'Cloud', 'Cloud'),
  dev: L('Desarrollo', 'Development', 'Développement'),
  other: L('Otros', 'Other', 'Autres'),
};

// common: offered before searching. secret: hidden by default. multiline: edited
// in a text area and offered as a download (`ext`). file: backed by an
// attachment. weak: too ordinary to interrupt somebody writing notes.
export const KINDS = [
  { id: 'text', group: 'basic', icon: 'text', common: true, label: L('Texto', 'Text', 'Texte') },
  { id: 'password', group: 'basic', icon: 'key', common: true, secret: true, label: L('Contraseña o secreto', 'Password or secret', 'Mot de passe ou secret'), keywords: 'clave pin' },
  { id: 'multiline', group: 'basic', icon: 'note', common: true, multiline: true, ext: 'txt', label: L('Texto largo', 'Long text', 'Texte long'), keywords: 'multilinea parrafo notas' },
  { id: 'url', group: 'basic', icon: 'globe', common: true, input: 'url', weak: true, label: L('Dirección web', 'Web address', 'Adresse web'), keywords: 'url enlace link' },
  { id: 'file', group: 'files', icon: 'attachment', common: true, file: true, label: L('Fichero', 'File', 'Fichier'), keywords: 'archivo adjunto p12 pdf attachment' },
  { id: 'image', group: 'files', icon: 'image', common: true, file: true, accept: 'image/*', label: L('Imagen', 'Image', 'Image'), keywords: 'foto png jpg firma captura photo' },
  { id: 'email', group: 'basic', icon: 'mail', input: 'email', weak: true, label: L('Correo', 'Email', 'E-mail') },
  { id: 'phone', group: 'basic', icon: 'phone', input: 'tel', label: L('Teléfono', 'Phone', 'Téléphone'), keywords: 'movil mobile' },
  { id: 'date', group: 'basic', icon: 'calendar', input: 'date', label: L('Fecha', 'Date', 'Date'), keywords: 'caducidad expiry' },
  { id: 'json', group: 'files', icon: 'braces', common: true, secret: true, multiline: true, ext: 'json', mime: 'application/json', label: L('Fichero JSON', 'JSON file', 'Fichier JSON'), keywords: 'config' },
  { id: 'env', group: 'files', icon: 'terminal', secret: true, multiline: true, ext: 'env', label: L('Variables de entorno (.env)', 'Environment variables (.env)', "Variables d'environnement (.env)"), keywords: 'dotenv' },
  { id: 'certificate', group: 'files', icon: 'shield', multiline: true, ext: 'pem', label: L('Certificado (PEM)', 'Certificate (PEM)', 'Certificat (PEM)'), keywords: 'x509 tls ssl crt' },
  { id: 'gcp_service_account', group: 'cloud', icon: 'cloud', secret: true, multiline: true, ext: 'json', mime: 'application/json', label: L('Cuenta de servicio de GCP', 'GCP service account', 'Compte de service GCP'), keywords: 'google cloud service account sa json key' },
  { id: 'aws_credentials', group: 'cloud', icon: 'cloud', secret: true, ext: 'ini', label: L('Credenciales de AWS', 'AWS credentials', 'Identifiants AWS'), keywords: 'amazon s3 access key scaleway ovh', parts: [['accessKeyId', 'Access key ID'], ['secretAccessKey', 'Secret access key', true], ['sessionToken', 'Session token', true], ['region', 'Region']] },
  { id: 'azure_credentials', group: 'cloud', icon: 'cloud', secret: true, ext: 'json', mime: 'application/json', label: L('Credenciales de Azure', 'Azure credentials', 'Identifiants Azure'), keywords: 'microsoft entra service principal', parts: [['tenantId', 'Tenant ID'], ['clientId', 'Client ID'], ['clientSecret', 'Client secret', true], ['subscriptionId', 'Subscription ID']] },
  { id: 'kubeconfig', group: 'cloud', icon: 'cloud', secret: true, multiline: true, ext: 'yaml', label: L('Kubeconfig', 'Kubeconfig', 'Kubeconfig'), keywords: 'kubernetes k8s cluster' },
  { id: 'api_token', group: 'dev', icon: 'key', secret: true, label: L('Token o clave de API', 'API key or token', "Clé ou jeton d'API"), keywords: 'github gitlab slack stripe openai anthropic bearer pat webhook' },
  { id: 'ssh_private_key', group: 'dev', icon: 'terminal', secret: true, multiline: true, ext: 'key', label: L('Clave privada SSH', 'SSH private key', 'Clé privée SSH'), keywords: 'openssh id_ed25519 id_rsa' },
  { id: 'ssh_public_key', group: 'dev', icon: 'terminal', multiline: true, ext: 'pub', label: L('Clave pública SSH', 'SSH public key', 'Clé publique SSH'), keywords: 'authorized_keys' },
  { id: 'private_key', group: 'dev', icon: 'lock', secret: true, multiline: true, ext: 'pem', label: L('Clave privada (PEM)', 'Private key (PEM)', 'Clé privée (PEM)'), keywords: 'rsa ec tls github app' },
  { id: 'pgp_key', group: 'dev', icon: 'lock', secret: true, multiline: true, ext: 'asc', label: L('Clave PGP', 'PGP key', 'Clé PGP'), keywords: 'gpg' },
  { id: 'jwt', group: 'dev', icon: 'key', secret: true, multiline: true, ext: 'jwt', label: L('Token JWT', 'JWT', 'Jeton JWT'), keywords: 'bearer' },
  { id: 'connection_string', group: 'dev', icon: 'database', secret: true, label: L('Cadena de conexión', 'Connection string', 'Chaîne de connexion'), keywords: 'base de datos database postgres mysql mongodb redis dsn' },
  { id: 'iban', group: 'other', icon: 'bank', label: L('IBAN', 'IBAN', 'IBAN'), keywords: 'banco cuenta bank account' },
  { id: 'wifi', group: 'other', icon: 'wifi', secret: true, label: L('Red wifi', 'Wi-Fi network', 'Réseau Wi-Fi'), keywords: 'wlan ssid router', parts: [['ssid', 'SSID'], ['password', 'Password', true], ['security', 'Security']] },
  { id: 'seed_phrase', group: 'other', icon: 'lock', secret: true, multiline: true, ext: 'txt', label: L('Frase de recuperación', 'Recovery phrase', 'Phrase de récupération'), keywords: 'seed wallet cripto codigos backup codes' },
];

const BY_ID = new Map(KINDS.map((k) => [k.id, k]));

/**
 * Everything but the basic kinds can also be the type of an item, whose first
 * field is then of that kind.
 */
export const ITEM_KINDS = KINDS.filter((k) => k.group !== 'basic');

/** The kind an item is of, or undefined for login, card, note and identity. */
export function itemKind(type) {
  return ITEM_KINDS.find((k) => k.id === type);
}

/** The kind of a stored field. Fields saved by older clients carry none. */
export function kindOf(cf) {
  return BY_ID.get(cf && cf.kind) || BY_ID.get(cf && cf.hidden ? 'password' : 'text');
}
export const kindById = (id) => BY_ID.get(id) || null;
export const kindLabel = (kind, locale) => kind.label[locale] || kind.label.en;

const fold = (s) => s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');

/** Kinds matching every word of the query, in any language. */
export function searchKinds(query, kinds = KINDS) {
  const words = fold(query || '').split(/\s+/).filter(Boolean);
  if (!words.length) return kinds.filter((k) => k.common);
  return kinds.filter((k) => {
    const hay = fold([k.id, ...Object.values(k.label), k.keywords || '', ...Object.values(GROUPS[k.group])].join(' '));
    return words.every((w) => hay.includes(w));
  });
}

// --- Detection --------------------------------------------------------------

const API_TOKEN = new RegExp('^(' + [
  'gh[pousr]_[A-Za-z0-9]{30,}', 'github_pat_\\w{40,}', 'glpat-[\\w-]{20,}',
  'xox[abeoprs]-[\\w-]{20,}', 'xapp-[\\w-]{20,}', 'https://hooks\\.slack\\.com/\\S+',
  '[srp]k_(live|test)_[A-Za-z0-9]{16,}', 'whsec_[A-Za-z0-9+/=]{20,}',
  'sk-[\\w-]{20,}', 'AIza[\\w-]{35}', 'ya29\\.[\\w.-]{20,}', 'GOCSPX-[\\w-]{20,}',
  'npm_[A-Za-z0-9]{36}', 'pypi-[\\w-]{40,}', 'SG\\.[\\w-]{16,}\\.[\\w-]{16,}',
  'hf_[A-Za-z0-9]{30,}', 'dop_v1_[a-f0-9]{64}', 'lin_api_[A-Za-z0-9]{30,}',
  'ssk_[\\w-]{20,}', '\\d{8,12}:[\\w-]{35}',
].join('|') + ')$');
const CONNECTION = /^(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|nats):\/\/\S+$/i;
const SSH_PUBLIC = /^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-(ssh|ecdsa)-\S+) AAAA[A-Za-z0-9+/=]+( .*)?$/;
const ENV_LINE = /^(export\s+)?[A-Za-z_][A-Za-z0-9_]*=.*$/;

/** Id of the kind a value clearly is, or null. 'totp' is a login's own field. */
export function detectKind(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length > 1024 * 1024) return null;

  if (/^otpauth:\/\//i.test(s)) return 'totp';
  if (s[0] === '{' || s[0] === '[') {
    const o = parseJson(s);
    if (o) {
      if (o.type === 'service_account' && o.private_key && o.client_email) return 'gcp_service_account';
      if (parseAws(s)) return 'aws_credentials';
      if (parseAzure(s)) return 'azure_credentials';
      return Object.keys(o).length ? 'json' : null;
    }
  }
  if (/-----BEGIN OPENSSH PRIVATE KEY-----/.test(s)) return 'ssh_private_key';
  if (/-----BEGIN PGP [A-Z ]+-----/.test(s)) return 'pgp_key';
  if (/-----BEGIN ([A-Z]+ )?PRIVATE KEY-----/.test(s)) return 'private_key';
  if (/-----BEGIN CERTIFICATE-----/.test(s)) return 'certificate';
  if (/^kind:\s*Config\s*$/m.test(s) && /^clusters:/m.test(s)) return 'kubeconfig';
  if (parseAws(s)) return 'aws_credentials';
  if (/^WIFI:/i.test(s) && parseWifi(s)) return 'wifi';

  const lines = s.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && l[0] !== '#');
  if (lines.length > 1) {
    return lines.every((l) => ENV_LINE.test(l)) ? 'env' : null;
  }
  if (SSH_PUBLIC.test(s)) return 'ssh_public_key';
  if (isIban(s)) return 'iban';
  if (/\s/.test(s)) return null;
  if (/^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*$/.test(s)) return 'jwt';
  if (API_TOKEN.test(s)) return 'api_token';
  if (CONNECTION.test(s)) return 'connection_string';
  if (/^https?:\/\/[^\s/]+\.\S+$/i.test(s)) return 'url';
  if (/^[^\s@:/]+@[^\s@:/]+\.[A-Za-z]{2,}$/.test(s)) return 'email';
  return null;
}

function parseJson(s) {
  try {
    const o = JSON.parse(s);
    return o && typeof o === 'object' ? o : null;
  } catch { return null; }
}

function isIban(s) {
  const c = s.replace(/[ -]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(c)) return false;
  let mod = 0;
  for (const ch of c.slice(4) + c.slice(0, 4)) {
    const n = parseInt(ch, 36);
    mod = (mod * (n > 9 ? 100 : 10) + n) % 97;
  }
  return mod === 1;
}

// --- Kinds made of parts ----------------------------------------------------
// The value is always the native format of the tool that reads it, so copying
// it, or `sesamo read`, gives something usable as it is.

const AWS_JSON = { AccessKeyId: 'accessKeyId', SecretAccessKey: 'secretAccessKey', SessionToken: 'sessionToken', Region: 'region', Expiration: '', UserName: '', Status: '', CreateDate: '', Version: '' };
const AWS_INI = { aws_access_key_id: 'accessKeyId', aws_secret_access_key: 'secretAccessKey', aws_session_token: 'sessionToken', region: 'region', aws_region: 'region', aws_default_region: 'region' };

// Anything with a key this does not know is left alone: turning it into parts
// would drop that key when saving.
function parseAws(s) {
  const out = {};
  if (s[0] === '{') {
    let o = parseJson(s);
    if (!o) return null;
    o = o.AccessKey || o.Credentials || o;
    for (const [k, v] of Object.entries(o)) {
      if (!Object.hasOwn(AWS_JSON, k)) return null;
      if (AWS_JSON[k]) out[AWS_JSON[k]] = String(v ?? '');
    }
  } else {
    const lines = s.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && l[0] !== '#' && l[0] !== ';');
    const csv = /^\uFEFF?access key id,secret access key$/i.test(lines[0] || '') && lines.length === 2 ? lines[1].split(',') : null;
    if (csv) {
      [out.accessKeyId, out.secretAccessKey] = csv;
    } else {
      for (const [i, line] of lines.entries()) {
        const section = /^\[(.+)\]$/.exec(line);
        if (section && i === 0) { out.profile = section[1].trim(); continue; }
        const m = /^(?:export\s+)?(\w+)\s*=\s*(.*)$/.exec(line);
        const key = m && m[1].toLowerCase();
        if (!m || !Object.hasOwn(AWS_INI, key)) return null;
        out[AWS_INI[key]] = m[2].replace(/^(["'])(.*)\1$/, '$2');
      }
    }
  }
  return out.accessKeyId && out.secretAccessKey ? out : null;
}

function formatAws(p) {
  const lines = [`[${p.profile || 'default'}]`, `aws_access_key_id = ${p.accessKeyId || ''}`, `aws_secret_access_key = ${p.secretAccessKey || ''}`];
  if (p.sessionToken) lines.push(`aws_session_token = ${p.sessionToken}`);
  if (p.region) lines.push(`region = ${p.region}`);
  return lines.join('\n') + '\n';
}

const AZURE_NAMES = { tenantId: 'tenantId', tenant: 'tenantId', clientId: 'clientId', appId: 'clientId', clientSecret: 'clientSecret', password: 'clientSecret', subscriptionId: 'subscriptionId' };

function parseAzure(s) {
  const o = parseJson(s);
  if (!o || Array.isArray(o)) return null;
  const out = { rest: {} };
  for (const [k, v] of Object.entries(o)) {
    if (Object.hasOwn(AZURE_NAMES, k)) out[AZURE_NAMES[k]] = String(v ?? '');
    else out.rest[k] = v;
  }
  return out.tenantId && out.clientId && out.clientSecret ? out : null;
}

function formatAzure(p) {
  const o = { ...p.rest, clientId: p.clientId || '', clientSecret: p.clientSecret || '', tenantId: p.tenantId || '' };
  if (p.subscriptionId) o.subscriptionId = p.subscriptionId;
  return JSON.stringify(o, null, 2);
}

const WIFI_NAMES = { S: 'ssid', P: 'password', T: 'security', H: 'hiddenNetwork' };

function parseWifi(s) {
  if (!/^WIFI:/i.test(s)) return null;
  const out = {};
  for (const m of s.slice(5).matchAll(/([A-Z]):((?:\\.|[^;\\])*);/gi)) {
    const name = WIFI_NAMES[m[1].toUpperCase()];
    if (name) out[name] = m[2].replace(/\\(.)/g, '$1');
  }
  return out.ssid ? out : null;
}

function formatWifi(p) {
  const q = (v) => String(v || '').replace(/([\\;,:"])/g, '\\$1');
  return `WIFI:T:${q(p.security || (p.password ? 'WPA' : 'nopass'))};S:${q(p.ssid)};P:${q(p.password)};${p.hiddenNetwork ? `H:${q(p.hiddenNetwork)};` : ''};`;
}

const FORMATS = {
  aws_credentials: [parseAws, formatAws],
  azure_credentials: [parseAzure, formatAzure],
  wifi: [parseWifi, formatWifi],
};

/** The parts of a value, or null when it is not in the format of its kind. */
export function parseParts(kindId, value) {
  return FORMATS[kindId] ? FORMATS[kindId][0](String(value || '').trim()) : null;
}
/** The value for some parts; '' when none is filled in. */
export function formatParts(kindId, parts) {
  const filled = kindById(kindId).parts.some(([name]) => parts[name]);
  return filled ? FORMATS[kindId][1](parts) : '';
}

/** What identifies a value without revealing it: [[name, text], ...]. */
export function summarize(kindId, value) {
  const s = String(value || '');
  const pick = (o, names) => names.filter((n) => o && o[n] != null && o[n] !== '').map((n) => [n, String(o[n])]);
  switch (kindId) {
    case 'gcp_service_account':
      return pick(parseJson(s), ['client_email', 'project_id', 'private_key_id']);
    case 'kubeconfig':
      return [['server', /^\s*server:\s*(\S+)/m], ['current-context', /^current-context:\s*(\S+)/m]]
        .map(([n, re]) => [n, (re.exec(s) || [])[1]]).filter(([, v]) => v);
    case 'jwt':
      try {
        const claims = JSON.parse(atob(s.trim().split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
        if (claims.exp) claims.exp = new Date(claims.exp * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
        return pick(claims, ['iss', 'exp']);
      } catch { return []; }
    case 'connection_string': {
      const m = /^[\w+]+:\/\/(?:[^@/]*@)?([^/?\s@]+)(?:\/([^?\s]*))?/.exec(s.trim());
      return m ? [['host', m[1]], ['database', m[2]]].filter(([, v]) => v) : [];
    }
    default:
      return [];
  }
}
