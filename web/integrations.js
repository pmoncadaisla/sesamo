// API keys modal: create, list and revoke the integration keys that let the
// sesamo CLI, the REST gateway and MCP clients open some of the user's vaults.
// The cryptography lives in integration-key.js; the app hands over what it
// needs through `deps` (same pattern as admin.js).

import { createIntegrationKey, expiryFromDays, keyStatus, usesOwnKey } from '/integration-key.js';

const RELEASES_URL = 'https://github.com/pmoncadaisla/sesamo/releases/latest';
const $ = (id) => document.getElementById(id);

let deps = null;
let vaultNames = {}; // id -> decrypted name

export function initIntegrations(d) {
  deps = d;
  $('btn-integrations').addEventListener('click', openIntegrations);
  $('btn-create-integration').addEventListener('click', create);
  $('btn-close-integrations').addEventListener('click', () => {
    deps.closeModal('modal-integrations');
    clearIntegrations();
  });
  $('integration-vaults').addEventListener('change', updateForm);
  $('integration-name').addEventListener('input', updateForm);
  $('integration-list').addEventListener('click', revoke);
}

/** Leaves neither the one-time key nor vault names in the DOM. */
export function clearIntegrations() {
  for (const id of ['integration-result', 'integration-vaults', 'integration-list']) $(id).innerHTML = '';
  $('integration-form').style.display = '';
  $('integration-name').value = '';
  vaultNames = {};
}

async function openIntegrations() {
  clearIntegrations();
  deps.openModal('modal-integrations');
  await renderVaults();
  await loadKeys();
}

async function renderVaults() {
  const { esc, escAttr, icon, t } = deps;
  await deps.loadVaults();
  const rows = [];
  for (const v of deps.vaults()) {
    let name;
    try {
      name = await deps.vaultName(v);
    } catch {
      continue; // a vault we cannot open cannot be granted
    }
    vaultNames[v.id] = name;
    rows.push(`<label class="checkbox-row integration-vault">
      <input type="checkbox" value="${escAttr(v.id)}"${usesOwnKey(v) ? '' : ' data-rekey="1"'}>
      <span>${esc(name)}</span>${v.team_id ? `<span class="badge-shared" title="${escAttr(t('vault.shared'))}">${icon('users', { size: 12 })}</span>` : ''}
    </label>`);
  }
  $('integration-vaults').innerHTML = rows.join('') || `<p class="label-hint">${esc(t('integrations.noVaults'))}</p>`;
  updateForm();
}

const checkedVaults = () => [...document.querySelectorAll('#integration-vaults input:checked')];

function updateForm() {
  const checked = checkedVaults();
  $('btn-create-integration').disabled = !checked.length || !$('integration-name').value.trim();
  $('integration-rekey-note').style.display = checked.some((c) => c.dataset.rekey) ? '' : 'none';
}

async function create() {
  const { t, toast } = deps;
  const ids = new Set(checkedVaults().map((c) => c.value));
  const btn = $('btn-create-integration');
  btn.disabled = true;
  btn.textContent = t('integrations.creating');
  try {
    const token = await createIntegrationKey({
      api: deps.api,
      name: $('integration-name').value.trim(),
      access: $('integration-access').value,
      expiresAt: expiryFromDays($('integration-expiry').value),
      vaults: deps.vaults().filter((v) => ids.has(v.id)),
      ...deps.secrets(),
    });
    showToken(token, await hostedAPI());
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.textContent = t('integrations.create');
    // Some vaults may have a new key even if a later step failed.
    await deps.onVaultsChanged();
    if ($('integration-form').style.display !== 'none') await renderVaults();
    await loadKeys();
  }
}

/** Whether this server answers REST and MCP itself (HOSTED_API). */
async function hostedAPI() {
  try {
    return (await (await fetch('/auth/mode')).json()).hosted_api === true;
  } catch {
    return false;
  }
}

function showToken(token, hosted) {
  const { esc, escAttr, icon, t } = deps;
  const url = location.origin;
  const block = (title, code) => `<div class="integration-snippet"><span>${esc(title)}</span><pre>${esc(code)}</pre></div>`;
  $('integration-form').style.display = 'none';
  $('integration-result').innerHTML = `
    <div class="share-url-row">
      <input type="text" id="integration-token" readonly spellcheck="false" value="${escAttr(token)}">
      <button class="btn-icon" id="btn-copy-integration" title="${escAttr(t('actions.copy'))}">${icon('copy', { size: 15 })}</button>
    </div>
    <p class="share-warning">${icon('alert', { size: 14 })} <span>${esc(t('integrations.once'))}</span></p>
    <p class="label-hint">${esc(t(hosted ? 'integrations.howtoHosted' : 'integrations.howto'))} <a href="${RELEASES_URL}" target="_blank" rel="noopener">${esc(t('integrations.download'))}</a></p>
    ${block(t('integrations.cli'), `sesamo login --url ${url}\nsesamo items`)}
    ${block(t('integrations.rest'), hosted
    ? `curl -H "Authorization: Bearer $SESAMO_KEY" ${url}/v1/items`
    : `sesamo serve --url ${url}\ncurl -H "Authorization: Bearer $SESAMO_KEY" http://127.0.0.1:7373/v1/items`)}
    ${block(t('integrations.mcp'), hosted
    ? `claude mcp add --transport http sesamo ${url}/mcp --header "Authorization: Bearer $SESAMO_KEY"`
    : `sesamo login --url ${url}\nclaude mcp add sesamo -- sesamo mcp`)}`;
  $('integration-token').addEventListener('focus', (e) => e.target.select());
  $('btn-copy-integration').addEventListener('click', () => {
    navigator.clipboard.writeText(token)
      .then(() => deps.toast(t('toast.copied')))
      .catch(() => deps.toast(t('toast.copyFailed'), true));
  });
}

async function loadKeys() {
  const { esc, escAttr, icon, t, formatRelative } = deps;
  let keys;
  try {
    keys = (await deps.api('GET', '/api/integration-keys')) || [];
  } catch (e) {
    $('integration-list').innerHTML = `<p class="label-hint">${esc(e.message)}</p>`;
    return;
  }
  $('integration-list').innerHTML = keys.map((k) => {
    const status = keyStatus(k);
    const names = k.vault_ids.map((id) => vaultNames[id] || t('integrations.unknownVault')).join(', ');
    const meta = [
      t(k.access === 'write' ? 'integrations.write' : 'integrations.read'),
      k.last_used_at ? `${t('devices.lastUsed')} ${formatRelative(k.last_used_at)}` : t('devices.never'),
    ];
    if (status === 'active') {
      meta.push(k.expires_at
        ? t('integrations.expiresOn', { date: new Date(k.expires_at).toLocaleDateString(deps.locale()) })
        : t('integrations.noExpiry'));
    }
    const badge = status === 'active' ? '' : ` <span class="device-badge-revoked">${esc(t(status === 'expired' ? 'integrations.expired' : 'devices.revoked'))}</span>`;
    return `<div class="device-row${status === 'active' ? '' : ' device-row-revoked'}">
      <span class="device-row-icon">${icon('key', { size: 14 })}</span>
      <span class="device-row-info">
        <span class="device-row-name">${esc(k.name)}${badge}</span>
        ${names ? `<span class="device-row-meta">${esc(names)}</span>` : ''}
        <span class="device-row-meta">${esc(meta.join(' · '))}</span>
      </span>
      ${status === 'revoked' ? '' : `<button class="btn-icon btn-icon-danger js-revoke-integration" data-id="${escAttr(k.id)}" data-name="${escAttr(k.name)}" title="${escAttr(t('devices.revoke'))}">${icon('trash', { size: 14 })}</button>`}
    </div>`;
  }).join('') || `<p class="label-hint">${esc(t('integrations.none'))}</p>`;
}

async function revoke(e) {
  const btn = e.target.closest('.js-revoke-integration');
  if (!btn || !confirm(deps.t('integrations.revokeConfirm', { name: btn.dataset.name }))) return;
  try {
    await deps.api('DELETE', `/api/integration-keys/${btn.dataset.id}`);
    deps.toast(deps.t('devices.revoked'));
  } catch (err) {
    deps.toast(err.message, true);
  }
  await loadKeys();
}
