'use strict';

/**
 * Stufe-2-Tests: Aktions-Framework (Dry-Run, Backup, Ablaufzeit, Audit-Log,
 * Healthcheck, Rollback) + privilegierter Helper. node:test, keine externen Deps.
 *
 * Deterministisch durch eigens registrierte Test-Aktionen - greift NICHT ins
 * echte System ein.
 */

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const actions = require('../server/lib/actions');
const events = require('../server/lib/events');
const db = require('../server/lib/db');
const helper = require('../server/lib/privilegedHelper');

// --- Test-Aktionen registrieren (beeinflussen kein echtes System) ---
let ran = { ok: false, fail: false };
actions.KINDS.__t_ok = {
  risk: 'safe', requiresHelper: false, label: 'TestOk',
  async preview() { return { kind: '__t_ok', target: 'T', effect: 'nichts (Test)', reversible: true }; },
  async run() { ran.ok = true; return { ok: true, backup: { restored: false }, detail: 'angewandt' }; },
  async undo(b) { b.restored = true; return { ok: true, detail: 'zurueckgerollt' }; },
  healthchecks() { return [() => ({ ok: true })]; },
};
actions.KINDS.__t_hcfail = {
  risk: 'safe', requiresHelper: false, label: 'TestHealthcheckFail',
  async preview() { return { kind: '__t_hcfail', target: 'T', effect: 'nichts', reversible: true }; },
  async run() { return { ok: true, backup: { undone: false }, detail: 'angewandt' }; },
  async undo(b) { b.undone = true; return { ok: true }; },
  healthchecks() { return [() => ({ ok: false, reason: 'absichtlich fehlgeschlagen' })]; },
};

test('Dry-Run: preview verändert nichts', async () => {
  ran.ok = false;
  const r = await actions.preview('__t_ok', {});
  assert.equal(r.ok, true);
  assert.equal(r.preview.kind, '__t_ok');
  assert.equal(ran.ok, false, 'run() darf im Dry-Run NICHT laufen');
});

test('Apply: Backup + Audit-Event + Action-ID', async () => {
  const r = await actions.apply('__t_ok', {}, { manual: true, reason: 'test', ttlSeconds: 3600 });
  assert.equal(r.ok, true);
  assert.ok(r.actionId, 'eindeutige Action-ID');
  assert.ok(r.expiresAt, 'Ablaufzeit gesetzt');
  const rec = db.get().getAction(r.actionId);
  assert.equal(rec.applied, true);
  assert.ok(rec.backup, 'Vorzustand gesichert');
  // Audit-Event vorhanden?
  const evs = events.list(50).filter((e) => e.type === 'action:__t_ok');
  assert.ok(evs.length >= 1, 'Audit-Event geschrieben');
});

test('Healthcheck-Fehler -> automatischer Rollback', async () => {
  const r = await actions.apply('__t_hcfail', {}, { manual: true });
  assert.equal(r.ok, false);
  assert.equal(r.healthcheckFailed, true);
  assert.equal(r.rolledBack, true, 'nach fehlgeschlagenem Healthcheck automatisch zurueckgerollt');
  const rec = db.get().getAction(r.actionId);
  assert.equal(rec.rolledBack, true);
});

test('Rollback stellt Vorzustand über das Backup wieder her', async () => {
  const r = await actions.apply('__t_ok', {}, { manual: true });
  const rb = await actions.rollback(r.actionId);
  assert.equal(rb.ok, true);
  const rec = db.get().getAction(r.actionId);
  assert.equal(rec.rolledBack, true);
});

test('Ablaufzeit: sweepExpired rollt abgelaufene Aktion zurück (auch nach Neustart)', async () => {
  // Simuliert eine VOR einem Neustart angewandte, inzwischen abgelaufene Aktion:
  const actionId = 'test-expired-' + Date.now();
  db.get().recordAction({
    actionId, timestamp: new Date().toISOString(), kind: '__t_ok', target: 'T', mode: 'safe_auto',
    dryRun: false, applied: true, rolledBack: false, backup: { restored: false },
    expiresAt: new Date(Date.now() - 1000).toISOString(), detail: 'abgelaufen',
  });
  const sweep = await actions.sweepExpired();
  assert.ok(sweep.actionIds.includes(actionId), 'abgelaufene Aktion wurde gekehrt');
  assert.equal(db.get().getAction(actionId).rolledBack, true);
});

test('Gleichzeitige Aktionen: eindeutige IDs, alle protokolliert', async () => {
  const results = await Promise.all([
    actions.apply('__t_ok', {}, { manual: true }),
    actions.apply('__t_ok', {}, { manual: true }),
    actions.apply('__t_ok', {}, { manual: true }),
  ]);
  const ids = new Set(results.map((r) => r.actionId));
  assert.equal(ids.size, 3, 'alle IDs eindeutig');
  for (const r of results) assert.ok(db.get().getAction(r.actionId), 'jede Aktion persistiert');
});

test('Monitor-Modus führt NIEMALS echte Auto-Aktionen aus', async () => {
  const prev = process.env.PROTECTION_MODE;
  process.env.PROTECTION_MODE = 'monitor';
  ran.ok = false;
  const r = await actions.apply('__t_ok', {}, { manual: false });
  assert.equal(r.suppressed, true);
  assert.equal(ran.ok, false, 'run() lief nicht');
  process.env.PROTECTION_MODE = prev || 'safe_auto';
});

test('Selbstaussperr-Schutz: block_ip verweigert Allowlist-IP (Guard vor Apply)', async () => {
  const prev = process.env.GUARD_ALLOWLIST;
  process.env.GUARD_ALLOWLIST = '198.51.100.7';
  const r = await actions.apply('block_ip', { ip: '198.51.100.7' }, { manual: true });
  assert.equal(r.ok, false);
  assert.equal(r.blocked, true, 'Allowlist-IP wird nie gesperrt');
  process.env.GUARD_ALLOWLIST = prev || '';
});

test('Emergency-Lockdown-Guard: ohne Allowlist verweigert (Selbstaussperr-Schutz)', async () => {
  const prev = process.env.GUARD_ALLOWLIST;
  process.env.GUARD_ALLOWLIST = '';
  const r = await actions.apply('emergency_lockdown', {}, { manual: true });
  assert.equal(r.ok, false);
  assert.equal(r.blocked, true);
  process.env.GUARD_ALLOWLIST = prev || '';
});

// --- Privilegierter Helper: feste Whitelist, keine Shell, geprüfte Parameter ---

test('Helper: unbekannte Aktion wird abgelehnt', () => {
  assert.equal(helper.validate('rm_rf', { path: '/' }).ok, false);
  assert.equal(helper.isAllowed('rm_rf'), false);
});

test('Helper: ungültige Parameter werden abgelehnt (keine ungeprüften Eingaben)', () => {
  assert.equal(helper.validate('stop_process', { pid: '0; rm -rf /' }).ok, false);
  assert.equal(helper.validate('stop_process', { pid: 1 }).ok, false); // init
  assert.equal(helper.validate('stop_process', { pid: 4242 }).ok, true);
  assert.equal(helper.validate('quarantine_file', { path: '../../etc/passwd' }).ok, false);
  assert.equal(helper.validate('quarantine_file', { path: 'relativ' }).ok, false);
  assert.equal(helper.validate('block_egress', { ip: 'nicht-ip' }).ok, false);
  assert.equal(helper.validate('block_egress', { ip: '203.0.113.9', port: 70000 }).ok, false);
  assert.equal(helper.validate('block_egress', { ip: '2001:db8::1' }).ok, true);
});

test('Helper: quarantine_file verschiebt real + ist umkehrbar', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'svx-'));
  const f = path.join(dir, 'boese.php');
  fs.writeFileSync(f, '<?php evil();');
  process.env.SERVNIX_QUARANTINE_DIR = path.join(dir, 'q');
  const r = helper.quarantineFile({ path: f });
  assert.equal(r.ok, true);
  assert.equal(fs.existsSync(f), false, 'Original verschoben');
  assert.equal(fs.existsSync(r.backup.to), true, 'in Quarantaene');
  const back = helper.restoreFile(r.backup);
  assert.equal(back.ok, true);
  assert.equal(fs.existsSync(f), true, 'wiederhergestellt');
});
