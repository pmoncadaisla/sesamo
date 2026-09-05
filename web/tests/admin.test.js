import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ADMIN_PAGES, filterUsers, compactNumber, monthLabel, niceMax, columnChart, renderAnalytics } from '../admin.js';

const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const t = (k, vars = {}) => k + Object.entries(vars).map(([a, b]) => ` ${a}=${b}`).join('');

test('ADMIN_PAGES lists the pages in sidebar order', () => {
  assert.deepEqual(ADMIN_PAGES, ['appearance', 'access', 'users', 'analytics']);
});

test('filterUsers matches email or display name, case-insensitively', () => {
  const users = [
    { email: 'ana@example.com', display_name: 'Ana López' },
    { email: 'bob@example.com', display_name: 'Bob' },
    { email: 'carla@other.org', display_name: '' },
  ];
  assert.equal(filterUsers(users, '').length, 3);
  assert.equal(filterUsers(users, '   ').length, 3);
  assert.deepEqual(filterUsers(users, 'LÓPEZ').map(u => u.email), ['ana@example.com']);
  assert.deepEqual(filterUsers(users, 'example').map(u => u.email), ['ana@example.com', 'bob@example.com']);
  assert.deepEqual(filterUsers(users, 'other.org').map(u => u.email), ['carla@other.org']);
  assert.equal(filterUsers(users, 'zzz').length, 0);
});

test('compactNumber keeps small numbers exact and compacts large ones', () => {
  assert.equal(compactNumber(0, 'en'), '0');
  assert.equal(compactNumber(1284, 'en'), '1,284');
  assert.equal(compactNumber(12900, 'en'), '12.9K');
  assert.equal(compactNumber(4200000, 'en'), '4.2M');
  assert.equal(compactNumber(undefined, 'en'), '0');
});

test('monthLabel renders a short month + 2-digit year in UTC', () => {
  assert.match(monthLabel('2026-09-01T00:00:00Z', 'en'), /^Sep 26$/);
  assert.match(monthLabel('2026-01-01T00:00:00Z', 'es'), /^ene 26$/i);
  assert.equal(monthLabel('garbage'), '');
});

test('niceMax rounds the axis top up to 1/2/5 x 10^k', () => {
  assert.equal(niceMax(0), 1);
  assert.equal(niceMax(1), 1);
  assert.equal(niceMax(3), 5);
  assert.equal(niceMax(7), 10);
  assert.equal(niceMax(10), 10);
  assert.equal(niceMax(43), 50);
  assert.equal(niceMax(120), 200);
  assert.equal(niceMax(999), 1000);
});

test('columnChart labels only the maximum, hovers every column, and ships a table view', () => {
  const series = [
    { month: '2026-07-01T00:00:00Z', count: 2 },
    { month: '2026-08-01T00:00:00Z', count: 9 },
    { month: '2026-09-01T00:00:00Z', count: 4 },
  ];
  const html = columnChart(series, { title: 'Signups <b>', locale: 'en', esc, tableLabel: 'Table' });
  assert.ok(html.includes('Signups &lt;b&gt;'), 'title is escaped');
  assert.equal((html.match(/class="col-value"/g) || []).length, 1, 'exactly one direct value label');
  assert.ok(html.includes('<span class="col-value">9</span>'));
  assert.equal((html.match(/class="col" title=/g) || []).length, 3, 'every column has a hover title');
  assert.ok(html.includes('style="height:90%"'), 'max column is 9/10 of a nice axis top of 10');
  assert.ok(html.includes('<summary>Table</summary>'));
  assert.equal((html.match(/<tr>/g) || []).length, 3, 'table view has one row per month');
});

test('columnChart with an empty or all-zero series still renders', () => {
  assert.ok(columnChart([], { title: 'x', esc }).includes('chart-card'));
  const html = columnChart([{ month: '2026-09-01T00:00:00Z', count: 0 }], { title: 'x', esc });
  assert.equal((html.match(/class="col-value"/g) || []).length, 0, 'no label when everything is zero');
});

test('renderAnalytics builds the KPI row and both charts from a snapshot', () => {
  const snap = {
    users_total: 40, users_set_up: 30, users_active_30d: 12,
    vaults_personal: 35, vaults_team: 6, items_total: 812, items_updated_30d: 90,
    teams_total: 4, passkeys_total: 7, devices_active: 9, share_links_active: 2,
    signups_by_month: [{ month: '2026-09-01T00:00:00Z', count: 5 }],
    items_by_month: [{ month: '2026-09-01T00:00:00Z', count: 50 }],
  };
  const html = renderAnalytics(snap, { t, esc, getLocale: () => 'en' });
  assert.equal((html.match(/class="stat-tile"/g) || []).length, 8);
  assert.ok(html.includes('admin.analytics.usersSetUp n=30 pct=75'));
  assert.equal((html.match(/class="chart-card"/g) || []).length, 2);
  assert.ok(html.includes('admin.analytics.footnote'));
});
