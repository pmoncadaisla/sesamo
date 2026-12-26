// fieldeditor.js — the custom fields of the item form: one row per field, a
// searchable picker of kinds, and the "this looks like..." suggestions.
//
// Nothing here encrypts or uploads. readFields() hands plain values back to
// saveItem(), which embeds them in the blob before encrypting it.

import { t, getLocale } from '/i18n.js';
import { icon } from '/icons.js';
import { MAX_ATTACHMENTS, fileToAttachment, attachmentDataUrl, formatSize } from '/attachments.js';
import { GROUPS, kindOf, kindById, kindLabel, searchKinds, KINDS, detectKind, parseParts, formatParts } from '/fieldkinds.js';

let host = null; // { list, toast, looseCount, takeTotp }
const rows = new Map(); // element -> { kind, value, parts, att }

/**
 * host.list: container of the rows. host.looseCount(): attachments that are not
 * fields. host.takeTotp(value, test): stores a TOTP secret in the login's own
 * field, or only says whether it could when `test` is true.
 */
export function initFieldEditor(options) { host = options; }

export const PREVIEWABLE = /^image\/(png|jpeg|gif|webp|avif|bmp|svg\+xml)$/;

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter(Boolean));
  return node;
}
function iconEl(name, size = 14) {
  const span = el('span', { className: 'cf-icon' });
  span.innerHTML = icon(name, { size });
  return span;
}
const label = (kind) => kindLabel(kind, getLocale());

// --- Rows -------------------------------------------------------------------

export function clearFields() {
  rows.clear();
  host.list.replaceChildren();
}

/** Show the fields of an item. Returns the attachments no field refers to. */
export function fillFields(customFields = [], attachments = []) {
  clearFields();
  const loose = [...attachments];
  for (const cf of customFields) {
    let att = null;
    if (kindOf(cf).file) {
      const i = loose.findIndex((a) => a.name === cf.value);
      if (i >= 0) [att] = loose.splice(i, 1);
    }
    addField(cf, att);
  }
  return loose;
}

export function addField(cf, att = null) {
  const kind = kindOf(cf);
  const row = el('div', { className: 'cf-row' });
  const state = { kind, value: cf.value || '', parts: null, att };
  rows.set(row, state);

  const kindBtn = el('button', { type: 'button', className: 'cf-kind' });
  kindBtn.addEventListener('click', () => openKindPicker(kindBtn, (k) => changeKind(row, k)));
  const labelInput = el('input', { type: 'text', className: 'cf-label', autocomplete: 'off', value: cf.label || '' });
  const hidden = el('input', { type: 'checkbox', className: 'cf-hidden', checked: !!cf.hidden });
  hidden.addEventListener('change', () => { state.revealed = false; cover(row); });
  const hide = el('label', { className: 'checkbox-row cf-hidden-toggle' }, hidden, el('span', { textContent: t('items.customFields.hide') }));
  const remove = el('button', { type: 'button', className: 'btn-icon btn-icon-danger cf-remove', title: t('actions.delete') }, iconEl('x'));
  remove.addEventListener('click', () => { rows.delete(row); row.remove(); });

  row.append(
    el('div', { className: 'cf-head' }, kindBtn, remove),
    el('label', { className: 'cf-line' }, el('span', { textContent: t('items.customFields.name') }), labelInput),
    el('div', { className: 'cf-body' }),
    hide,
  );
  host.list.append(row);
  drawBody(row);
  return row;
}

/** Add an empty field, or one holding a value, and put the cursor in it. */
export function addNewField(kind, value = '', att = null, { first = false } = {}) {
  const row = addField({ kind: kind.id, label: '', value, hidden: !!kind.secret }, att);
  if (first && host.list.firstChild !== row) {
    host.list.prepend(row);
    const entries = [...rows];
    rows.clear();
    for (const [r, state] of [entries.at(-1), ...entries.slice(0, -1)]) rows.set(r, state);
  }
  row.scrollIntoView({ block: 'nearest' });
  (value || att ? row.querySelector('.cf-label') : row.querySelector('.cf-body input:not([type=file]), .cf-body textarea') || row.querySelector('.cf-label')).focus();
  return row;
}

export const hasField = (kind) => [...rows.values()].some((s) => s.kind === kind);

/** Take away the field of that kind if nothing was written in it. */
export function removeEmptyField(kind) {
  for (const [row, state] of rows) {
    if (state.kind !== kind || state.att || currentValue(state) || row.querySelector('.cf-label').value.trim()) continue;
    rows.delete(row);
    row.remove();
    return;
  }
}

export async function addFileField(file) {
  const att = await readFile(file);
  if (att) addNewField(kindById(PREVIEWABLE.test(att.type) ? 'image' : 'file'), att.name, att);
}

// Whether the value is hidden is also how it is edited: covered until the eye
// is pressed. Done with CSS because a password input cannot have several lines
// and browsers offer to save what is typed in one.
function cover(row) {
  const state = rows.get(row);
  const hidden = row.querySelector('.cf-hidden').checked;
  const covered = hidden && !state.revealed;
  for (const input of row.querySelectorAll('.cf-secret')) {
    input.classList.toggle('cf-covered', covered);
  }
  for (const eye of row.querySelectorAll('.cf-eye')) {
    eye.style.display = hidden ? '' : 'none';
    eye.title = t(state.revealed ? 'actions.hide' : 'actions.show');
    eye.setAttribute('aria-label', eye.title);
    eye.replaceChildren(iconEl(state.revealed ? 'eyeOff' : 'eye', 15));
  }
}

/** A secret input with the button to see it. */
function withEye(row, input) {
  const eye = el('button', { type: 'button', className: 'btn-icon cf-eye' });
  eye.addEventListener('click', () => { const state = rows.get(row); state.revealed = !state.revealed; cover(row); });
  input.classList.add('cf-secret');
  input.setAttribute('data-1p-ignore', '');
  return el('div', { className: 'cf-value-row' }, input, eye);
}

function drawBody(row) {
  const state = rows.get(row);
  const { kind } = state;
  row.querySelector('.cf-kind').replaceChildren(iconEl(kind.icon), el('span', { textContent: label(kind) }), iconEl('chevronDown', 12));
  row.querySelector('.cf-label').placeholder = kind.id === 'text' || kind.id === 'password' ? t('items.customFields.namePlaceholder') : label(kind);
  row.querySelector('.cf-hidden-toggle').style.display = kind.file ? 'none' : '';

  const body = row.querySelector('.cf-body');
  body.replaceChildren();
  state.parts = null;

  if (kind.file) {
    drawFile(row, body);
    return;
  }
  // A value that is not in the format of its kind is edited as it is.
  if (kind.parts) state.parts = state.value ? parseParts(kind.id, state.value) : {};
  if (state.parts) {
    const grid = el('div', { className: 'cf-parts' });
    for (const [name, text, secret] of kind.parts) {
      const input = el('input', { type: 'text', autocomplete: 'off', spellcheck: false, value: state.parts[name] || '' });
      input.addEventListener('input', () => { state.parts[name] = input.value.trim(); });
      // The whole credential pasted into one of its parts fills them all.
      input.addEventListener('paste', (e) => {
        const text = e.clipboardData?.getData('text') || '';
        if (!parseParts(kind.id, text)) return;
        e.preventDefault();
        state.value = text;
        drawBody(row);
      });
      grid.append(el('label', {}, el('span', { textContent: text }), secret ? withEye(row, input) : input));
    }
    body.append(grid);
  } else {
    // Line breaks have to survive whatever the kind: an <input> drops them.
    const multiline = kind.multiline || kind.parts || state.value.includes('\n');
    const input = multiline
      ? el('textarea', { className: 'cf-value mono', rows: 4, spellcheck: false })
      : el('input', { className: 'cf-value', type: 'text', inputMode: kind.input && kind.input !== 'date' ? kind.input : '' });
    if (kind.input === 'date' && /^(\d{4}-\d\d-\d\d)?$/.test(state.value)) input.type = 'date';
    input.autocomplete = 'off';
    input.placeholder = t('items.customFields.valuePlaceholder');
    input.setAttribute('aria-label', t('items.customFields.value'));
    input.value = state.value;
    input.addEventListener('input', () => { state.value = input.value; suggestForRow(row); });
    input.addEventListener('paste', (e) => {
      const text = e.clipboardData?.getData('text') || '';
      if (multiline || !/[\r\n]/.test(text.trim()) || input.value) return;
      e.preventDefault();
      state.value = text;
      drawBody(row);
    });
    body.append(el('label', { className: 'cf-line' }, el('span', { textContent: t('items.customFields.value') }), withEye(row, input)));
  }
  cover(row);
  if (kind.multiline || kind.parts) body.append(fileButton(t('fieldkinds.loadFile'), '', (file) => loadText(row, file)));
  suggestForRow(row);
}

function drawFile(row, body) {
  const { kind, att, value } = rows.get(row);
  const line = el('div', { className: 'cf-file' });
  if (att && PREVIEWABLE.test(att.type)) {
    line.append(el('img', { className: 'cf-thumb', src: attachmentDataUrl(att), alt: '' }));
  }
  line.append(el('span', {
    className: 'cf-file-name',
    textContent: att ? `${att.name} · ${formatSize(att.size)}` : (value ? t('fieldkinds.missing', { name: value }) : ''),
  }));
  line.append(fileButton(att ? t('fieldkinds.replace') : t('fieldkinds.choose'), kind.accept || '', async (file) => {
    const next = await readFile(file, att ? 1 : 0);
    if (!next || !rows.has(row)) return;
    Object.assign(rows.get(row), { att: next, value: next.name });
    drawBody(row);
  }));
  body.append(line);
  suggestForRow(row);
}

function fileButton(text, accept, onFile) {
  const input = el('input', { type: 'file', className: 'import-file-input-hidden', accept });
  input.addEventListener('change', () => {
    const [file] = input.files || [];
    input.value = '';
    if (file) onFile(file);
  });
  return el('label', { className: 'attach-add-btn cf-file-btn' }, iconEl('upload'), el('span', { textContent: text }), input);
}

/** Read a file within the limits of an item. `freed`: attachments it replaces. */
async function readFile(file, freed = 0) {
  const used = host.looseCount() + [...rows.values()].filter((s) => s.att).length - freed;
  if (used >= MAX_ATTACHMENTS) {
    host.toast(t('Máximo {n} adjuntos por elemento', { n: MAX_ATTACHMENTS }), true);
    return null;
  }
  try {
    return await fileToAttachment(file);
  } catch (err) {
    host.toast(err?.message === 'too-big' ? t('items.attachments.tooBig') : (err?.message || 'Error'), true);
    return null;
  }
}

/** Text of an attachment, or null when its bytes are not UTF-8 text. */
function attachmentText(att) {
  try {
    const bytes = Uint8Array.from(atob(att.data), (c) => c.charCodeAt(0));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return text.includes('\0') ? null : text;
  } catch { return null; }
}

async function loadText(row, file) {
  let att;
  try { att = await fileToAttachment(file); } catch { host.toast(t('items.attachments.tooBig'), true); return; }
  const text = attachmentText(att);
  if (text === null) { host.toast(t('fieldkinds.notText'), true); return; }
  if (!rows.has(row)) return;
  rows.get(row).value = text;
  drawBody(row);
}

// Changing the kind never throws the value away: text becomes a file and a text
// file becomes its contents.
async function changeKind(row, next) {
  const state = rows.get(row);
  if (!state || next === state.kind) return;
  const value = currentValue(state);
  if (next.file && !state.kind.file) {
    state.att = value ? await readFile(new File([value], `${row.querySelector('.cf-label').value.trim() || 'file'}.${state.kind.ext || 'txt'}`, { type: state.kind.mime || 'text/plain' })) : null;
    if (value && !state.att) return;
    state.value = state.att ? state.att.name : '';
  } else if (!next.file && state.kind.file) {
    const text = state.att ? attachmentText(state.att) : '';
    if (text === null) { host.toast(t('fieldkinds.notText'), true); return; }
    state.att = null;
    state.value = text;
  } else {
    state.value = value;
  }
  const hidden = row.querySelector('.cf-hidden');
  if (hidden.checked === !!state.kind.secret) hidden.checked = !!next.secret;
  state.kind = next;
  drawBody(row);
}

const currentValue = (s) => (s.kind.parts && s.parts ? formatParts(s.kind.id, s.parts) : s.value);

/** The fields as stored, and the attachments they own. */
export function readFields(loose = []) {
  const customFields = [];
  const attachments = [];
  const taken = new Set(loose.map((a) => a.name));
  for (const [row, state] of rows) {
    const { kind } = state;
    let value = currentValue(state);
    let name = row.querySelector('.cf-label').value.trim();
    if (state.att) {
      const att = { ...state.att, name: uniqueName(state.att.name, taken) };
      taken.add(att.name);
      attachments.push(att);
      value = att.name;
    }
    if (!name && !value) continue;
    if (!name && kind.id !== 'text' && kind.id !== 'password') name = label(kind);
    const field = { label: name, value, hidden: !kind.file && row.querySelector('.cf-hidden').checked };
    if (kind.id !== 'text' && kind.id !== 'password') field.kind = kind.id;
    customFields.push(field);
  }
  return { customFields, attachments };
}

function uniqueName(name, taken) {
  const dot = name.lastIndexOf('.');
  const [base, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ''];
  let out = name;
  for (let n = 2; taken.has(out); n++) out = `${base} (${n})${ext}`;
  return out;
}

// --- Suggestions ------------------------------------------------------------

function suggestion(kind, onAccept, onDismiss) {
  const yes = el('button', { type: 'button', className: 'btn btn-secondary btn-small', textContent: t('fieldkinds.use') });
  const no = el('button', { type: 'button', className: 'btn-icon', title: t('actions.close') }, iconEl('x', 13));
  const box = el('div', { className: 'cf-suggest' }, iconEl('sparkles'),
    el('span', { textContent: t('fieldkinds.suggest', { kind: kind === 'totp' ? 'TOTP' : label(kind) }) }), yes, no);
  box.setAttribute('role', 'status');
  yes.addEventListener('click', () => { box.remove(); onAccept(); });
  no.addEventListener('click', () => { box.remove(); onDismiss?.(); });
  return box;
}

function suggestForRow(row) {
  const state = rows.get(row);
  row.querySelector('.cf-suggest')?.remove();
  const plain = ['text', 'password', 'multiline', 'file'].includes(state.kind.id);
  if (!plain || state.dismissed) return;
  const id = detectKind(state.att ? attachmentText(state.att) : state.value);
  const kind = kindById(id);
  if (!kind || (state.att && !kind.multiline && !kind.parts)) return;
  row.append(suggestion(kind, () => changeKind(row, kind), () => { state.dismissed = true; }));
}

/**
 * Offer to turn what is pasted into `input` into a field of its own. With
 * `strict`, only for values that make no sense in that input, such as a JSON
 * file in the password box.
 */
export function watchPaste(input, { strict = false } = {}) {
  const anchor = input.closest('.form-group');
  const clear = () => anchor.querySelector('.cf-suggest')?.remove();
  input.addEventListener('paste', (e) => {
    clear();
    const text = e.clipboardData?.getData('text') || '';
    const files = [...(e.clipboardData?.files || [])];
    if (!text && files.length && !strict) {
      e.preventDefault();
      (async () => { for (const f of files) await addFileField(f); })();
      return;
    }
    const id = detectKind(text);
    const kind = id === 'totp' ? (host.takeTotp(text.trim(), true) ? 'totp' : null) : kindById(id);
    if (!kind || kind.weak || (strict && kind !== 'totp' && !kind.multiline && !kind.parts)) return;
    anchor.append(suggestion(kind, () => {
      cutOut(input, text);
      if (kind === 'totp') host.takeTotp(text.trim());
      else addNewField(kind, text.trim());
    }));
  });
  input.addEventListener('input', () => { if (!input.value) clear(); });
}

// Take the pasted text back out of the input, which may have changed its line
// breaks (<textarea>) or dropped them (<input>).
function cutOut(input, text) {
  for (const form of [text, text.replace(/\r\n?/g, '\n'), text.replace(/[\r\n]/g, '')]) {
    const at = input.value.lastIndexOf(form);
    if (at < 0) continue;
    input.value = (input.value.slice(0, at).trimEnd() + '\n' + input.value.slice(at + form.length).trimStart()).trim();
    input.dispatchEvent(new Event('input'));
    return;
  }
}

export function clearSuggestions(root) {
  root.querySelectorAll('.cf-suggest').forEach((n) => n.remove());
}

// --- Kind picker ------------------------------------------------------------

let picker = null;

export function closeKindPicker() {
  if (!picker) return;
  document.removeEventListener('pointerdown', picker.outside, true);
  window.removeEventListener('resize', closeKindPicker);
  picker.box.remove();
  const { anchor } = picker;
  picker = null;
  anchor.focus();
}

/**
 * Short list of the usual kinds with a search box over all of them, or the
 * whole list when `from` narrows it down.
 */
export function openKindPicker(anchor, onPick, from = KINDS) {
  const again = picker?.anchor === anchor;
  closeKindPicker();
  if (again) return;

  const search = el('input', { type: 'text', placeholder: t('fieldkinds.search'), autocomplete: 'off', spellcheck: false });
  search.setAttribute('role', 'combobox');
  search.setAttribute('aria-expanded', 'true');
  search.setAttribute('aria-controls', 'kind-picker-list');
  const list = el('div', { className: 'kind-list', id: 'kind-picker-list' });
  list.setAttribute('role', 'listbox');
  const box = el('div', { className: 'kind-picker' }, el('div', { className: 'kind-search' }, iconEl('search'), search), list);
  let all = from !== KINDS;
  let active = 0;

  const options = () => [...list.querySelectorAll('.kind-option')];
  const mark = (i) => {
    const opts = options();
    if (!opts.length) { search.removeAttribute('aria-activedescendant'); return; }
    active = (i + opts.length) % opts.length;
    opts.forEach((o, n) => o.setAttribute('aria-selected', String(n === active)));
    opts[active].scrollIntoView({ block: 'nearest' });
    search.setAttribute('aria-activedescendant', opts[active].id);
  };
  const draw = () => {
    const query = search.value.trim();
    const kinds = all && !query ? from : searchKinds(query, from);
    const grouped = all || query;
    const nodes = [];
    const groups = grouped ? Object.keys(GROUPS) : [null];
    for (const g of groups) {
      const inGroup = g ? kinds.filter((k) => k.group === g) : kinds;
      if (g && inGroup.length) nodes.push(el('div', { className: 'kind-group', textContent: GROUPS[g][getLocale()] || GROUPS[g].en }));
      for (const k of inGroup) nodes.push(option(k.id, k.icon, label(k), () => { closeKindPicker(); onPick(k); }));
    }
    if (!kinds.length) nodes.push(el('div', { className: 'kind-empty', textContent: t('fieldkinds.none') }));
    if (!grouped) nodes.push(option('more', 'dots', t('fieldkinds.all', { n: KINDS.length }), () => { all = true; draw(); search.focus(); }));
    list.replaceChildren(...nodes);
    mark(0);
  };
  const option = (id, iconName, text, onClick) => {
    const b = el('button', { type: 'button', className: 'kind-option', id: `kind-option-${id}`, tabIndex: -1 }, iconEl(iconName, 15), el('span', { textContent: text }));
    b.setAttribute('role', 'option');
    b.addEventListener('click', onClick);
    return b;
  };

  search.addEventListener('input', draw);
  box.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') mark(active + 1);
    else if (e.key === 'ArrowUp') mark(active - 1);
    else if (e.key === 'Enter') options()[active]?.click();
    else if (e.key === 'Escape' || e.key === 'Tab') closeKindPicker();
    else return;
    e.preventDefault();
    e.stopPropagation(); // Escape would close the whole form
  });

  const outside = (e) => { if (!box.contains(e.target) && !anchor.contains(e.target)) closeKindPicker(); };
  document.addEventListener('pointerdown', outside, true);
  window.addEventListener('resize', closeKindPicker);
  picker = { box, anchor, outside };
  document.body.append(box);
  draw();

  // Fixed, so the scrolling form does not clip it. It opens towards the side
  // with more room.
  const r = anchor.getBoundingClientRect();
  const below = window.innerHeight - r.bottom - 12;
  const above = r.top - 12;
  box.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - box.offsetWidth - 8))}px`;
  if (below >= 300 || below >= above) {
    box.style.top = `${r.bottom + 4}px`;
    box.style.maxHeight = `${Math.min(380, below)}px`;
  } else {
    box.style.bottom = `${window.innerHeight - r.top + 4}px`;
    box.style.maxHeight = `${Math.min(380, above)}px`;
  }
  search.focus();
}
