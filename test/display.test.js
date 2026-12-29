'use strict';

const test = require('node:test');
const assert = require('node:assert');
const actions = require('../server/lib/actions');
const display = require('../server/lib/display');

// --- Status-Ableitung (Basis fuer die Statusfilter) ---

test('status: proposed/applied/expired/rolledback/failed', () => {
  const past = '2000-01-01T00:00:00.000Z';
  const future = '2999-01-01T00:00:00.000Z';
  assert.strictEqual(actions.status({ dryRun: true, applied: false }), 'proposed');
  assert.strictEqual(actions.status({ applied: true, expiresAt: future }, '2026-01-01T00:00:00.000Z'), 'applied');
  assert.strictEqual(actions.status({ applied: true, expiresAt: past }, '2026-01-01T00:00:00.000Z'), 'expired');
  assert.strictEqual(actions.status({ applied: true, expiresAt: null }, '2026-01-01T00:00:00.000Z'), 'applied');
  assert.strictEqual(actions.status({ rolledBack: true, applied: false }), 'rolledback');
  assert.strictEqual(actions.status({ dryRun: false, applied: false, rolledBack: false }), 'failed');
  assert.strictEqual(actions.status(null), 'failed');
});

// --- Filter: Status + Suche (Action-ID, IP, Incident-ID) ---

const SAMPLE = [
  { actionId: 'a-1', kind: 'block_ip', target: '1.2.3.4', status: 'applied' },
  { actionId: 'a-2', kind: 'block_ip', target: '9.9.9.9', status: 'rolledback' },
  { actionId: 'a-3', kind: 'tighten_ratelimit', target: null, status: 'failed' },
];
const INCIDENTS = [{ incidentId: 'inc-77', entityType: 'sourceIp', entityKey: '1.2.3.4' }];

test('filterActions: Statusfilter', () => {
  assert.strictEqual(display.filterActions(SAMPLE, { status: 'all' }).length, 3);
  assert.deepStrictEqual(display.filterActions(SAMPLE, { status: 'applied' }).map((a) => a.actionId), ['a-1']);
  assert.deepStrictEqual(display.filterActions(SAMPLE, { status: 'rolledback' }).map((a) => a.actionId), ['a-2']);
  assert.strictEqual(display.filterActions(SAMPLE, { status: 'expired' }).length, 0);
});

test('filterActions: Suche nach Action-ID, IP und Incident-ID', () => {
  assert.deepStrictEqual(display.filterActions(SAMPLE, { query: 'a-2' }).map((a) => a.actionId), ['a-2']);
  assert.deepStrictEqual(display.filterActions(SAMPLE, { query: '9.9.9.9' }).map((a) => a.actionId), ['a-2']);
  // Incident-ID loest ueber die Ziel-IP auf
  assert.deepStrictEqual(display.filterActions(SAMPLE, { query: 'inc-77', incidents: INCIDENTS }).map((a) => a.actionId), ['a-1']);
  // leere Suche -> alles
  assert.strictEqual(display.filterActions(SAMPLE, { query: '' }).length, 3);
});

test('filterActions veraendert das Original nicht (nichts geloescht)', () => {
  const copy = JSON.parse(JSON.stringify(SAMPLE));
  display.filterActions(SAMPLE, { status: 'applied', query: 'x' });
  assert.deepStrictEqual(SAMPLE, copy);
});

// --- Einklappen: kritische bleiben sichtbar ---

test('collapseActions: kritische (failed/rolledback) werden nie eingeklappt', () => {
  const many = [];
  for (let i = 0; i < 8; i++) many.push({ actionId: 'ok-' + i, status: 'applied' });
  many.push({ actionId: 'crit', status: 'failed' });
  const { shown, older } = display.collapseActions(many, { recent: 3, collapse: true });
  assert.ok(shown.some((a) => a.actionId === 'crit'), 'kritische Aktion sichtbar');
  assert.ok(older.length > 0, 'aeltere eingeklappt');
  // zusammen weiterhin alle 9 (nichts verloren)
  assert.strictEqual(shown.length + older.length, 9);
});

// --- Gruppierung ---

test('groupEvents: gleiche aufeinanderfolgende Events werden gruppiert, Einzel-Events bleiben erhalten', () => {
  const evs = [
    { type: 'block', ip: '5.5.5.5' },
    { type: 'block', ip: '5.5.5.5' },
    { type: 'block', ip: '5.5.5.5' },
    { type: 'block', ip: '6.6.6.6' },
  ];
  const groups = display.groupEvents(evs);
  assert.strictEqual(groups.length, 2);
  assert.strictEqual(groups[0].items.length, 3, 'drei Einzelereignisse erhalten');
  assert.strictEqual(groups[1].items.length, 1);
  // kein Event verloren
  const total = groups.reduce((n, g) => n + g.items.length, 0);
  assert.strictEqual(total, evs.length);
});

test('groupEvents: kritische Events werden NICHT gruppiert (einzeln nachvollziehbar)', () => {
  const evs = [
    { type: 'usb-detected', detail: 'sda' },
    { type: 'usb-detected', detail: 'sda' },
  ];
  const groups = display.groupEvents(evs);
  assert.strictEqual(groups.length, 2, 'jedes kritische Event bleibt einzeln');
});

// --- Detailansicht ---

test('actionDetail: enthaelt Beweise, Backup, Healthcheck, Ablaufzeit, Rollback-Flag', () => {
  const rec = {
    actionId: 'a-1', kind: 'block_ip', target: '1.2.3.4', applied: true,
    expiresAt: '2999-01-01T00:00:00.000Z', backup: { ip: '1.2.3.4' },
    evidence: ['bruteforce'], healthcheck: 'ok', confidence: 0.9, status: 'applied',
  };
  const d = display.actionDetail(rec);
  assert.deepStrictEqual(d.evidence, ['bruteforce']);
  assert.deepStrictEqual(d.backup, { ip: '1.2.3.4' });
  assert.strictEqual(d.healthcheck, 'ok');
  assert.strictEqual(d.expiresAt, '2999-01-01T00:00:00.000Z');
  assert.strictEqual(d.canRollback, true);
});

test('actionDetail: zurueckgerollte Aktion kann nicht erneut zurueckgerollt werden', () => {
  const d = display.actionDetail({ actionId: 'a-2', status: 'rolledback' });
  assert.strictEqual(d.canRollback, false);
});

// --- Rollback-Fehler (ueber die sichere API) ---

test('rollback: unbekannte Action-ID -> sichtbarer Fehler', async () => {
  const r = await actions.rollback('does-not-exist');
  assert.strictEqual(r.ok, false);
  assert.ok(r.error && /nicht gefunden/i.test(r.error), 'Fehlermeldung vorhanden');
});
