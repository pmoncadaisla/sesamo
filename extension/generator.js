// ============================================================
// Sésamo — Password & passphrase generator + strength estimator
//
// Cryptographically secure: crypto.getRandomValues with
// rejection sampling (no modulo bias).
// ============================================================

const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}<>?.,;:',
};
const AMBIGUOUS = /[Il1O0o|`'"]/g;

// 256 short, ASCII-only, easy-to-type words (Spanish & international roots)
// for memorable passphrases (8 bits of entropy per word).
const WORDS = (
  'abeja abrir acero agua aire alba aldea alfar algodon aliento aliso alma alto ambar amigo ancla ' +
  'andar anhelo anillo arena arpa arbol arco aroma arroz ascuas atlas avena avion azul bahia balda ' +
  'balsa banca barco barro bazar beca bella berro brisa brote bruma bueno cable cabra cacao cadena ' +
  'cafe caja calma calor campo canal canto capa cardo carga carpa carro carta casa cauce cedro ' +
  'ceja cena cereza cero cesta cielo cima cinco cinta cirio cisne clave clavo clima cobre coche ' +
  'coco cola colina color cometa coral corcel corto costa crista cuadro cuarto cuerda cueva cumbre ' +
  'cuna dado dardo delfin delta disco dulce duna eco editor eje encina enero enlace erizo escala ' +
  'espejo espuma estrella faro fecha fresa fibra fiesta fila finca firma flama flauta flecha flor ' +
  'foca foco fondo forma foso fruta fuego fuente fuerza gala galgo ganso garza gato gema gesto ' +
  'globo goma gorra gota grano grava grifo grillo gruta guante guia haba halcon harina helio hierba ' +
  'higo hilo hoja honda hora horno hueso humo icono ideal isla jabon jade jarra jaula jazmin joven ' +
  'juego junio junta kiwi labor ladera lago llama lana lanza lapiz largo laurel lazo leche lema ' +
  'lente leon letra libro lienzo limon lino lirio listo litio llama llave lluvia lobo lodo loma ' +
  'lona loro lucero lugar luna lupa luz madera magia maiz malva mambo mango manta mapa marca marea ' +
  'marfil marte masa mastil mayo mecedora medusa menta mesa metal metro miel mimbre mina mirar ' +
  'mito moda molde molino moneda monte mora morro motor mundo mural musgo nacar nado naranja nave ' +
  'neblina nieve nido niebla nivel noble noche nogal norma norte nota nube nudo nuez oasis ocre ' +
  'oeste ola olivo olmo onda opalo opera orbita orden oreja oriente oro oruga ostra otono oveja'
).split(' ');

function randomIndex(max) {
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let x;
  do {
    crypto.getRandomValues(buf);
    x = buf[0];
  } while (x >= limit);
  return x % max;
}

export function generatePassword(opts = {}) {
  const {
    length = 20,
    lower = true,
    upper = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = false,
  } = opts;

  const clean = s => excludeAmbiguous ? s.replace(AMBIGUOUS, '') : s;
  const activeSets = [];
  if (lower) activeSets.push(clean(SETS.lower));
  if (upper) activeSets.push(clean(SETS.upper));
  if (digits) activeSets.push(clean(SETS.digits));
  if (symbols) activeSets.push(clean(SETS.symbols));
  if (!activeSets.length) activeSets.push(clean(SETS.lower));

  const pool = activeSets.join('');
  const len = Math.max(1, Math.min(128, Math.floor(length) || 20));
  const chars = [];
  // Guarantee at least one char from each selected set when length allows.
  if (len >= activeSets.length) {
    for (const set of activeSets) {
      chars.push(set[randomIndex(set.length)]);
    }
  }
  while (chars.length < len) {
    chars.push(pool[randomIndex(pool.length)]);
  }
  // Fisher-Yates shuffle.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export function generatePassphrase(opts = {}) {
  const {
    words = 5,
    separator = '-',
    capitalize = true,
    number = true,
  } = opts;

  const count = Math.max(3, Math.min(10, Math.floor(words) || 5));
  const picked = [];
  for (let i = 0; i < count; i++) {
    let w = WORDS[randomIndex(WORDS.length)];
    if (capitalize) w = w.charAt(0).toUpperCase() + w.slice(1);
    picked.push(w);
  }
  if (number) {
    const idx = randomIndex(picked.length);
    picked[idx] += String(randomIndex(100));
  }
  return picked.join(separator);
}

export function passwordStrength(pw) {
  if (!pw) return { score: 0, bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  const unique = new Set(pw).size;
  const effectiveLen = Math.min(pw.length, unique * 1.5);
  const bits = Math.round(effectiveLen * Math.log2(Math.max(pool, 1)));
  let score = 0;
  if (pw.length < 8 || bits < 32) score = 0;
  else if (bits < 48) score = 1;
  else if (bits < 64) score = 2;
  else if (bits < 88) score = 3;
  else score = 4;
  return { score, bits };
}

if (typeof self !== 'undefined') {
  self.MP_generator = { generatePassword, generatePassphrase, passwordStrength };
}
