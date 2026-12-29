'use strict';

const test = require('node:test');
const assert = require('node:assert');
const aa = require('../server/lib/availabilityActions');
const advisor = require('../server/lib/availabilityAdvisor');
const blocklist = require('../server/lib/blocklist');

// --- planFor: Empfehlung -> geplante Aktion ---

test('planFor: block-confirmed-source -> block_ip mit Ziel-IP', () => {
  const p = aa.planFor({ actionable: true, action: 'block-confirmed-source', target: { ip: '203.0.113.9' } });
  assert.strictEqual(p.actionable, true);
  assert.strictEqual(p.actionKind, 'block_ip');
  assert.strictEqual(p.params.ip, '203.0.113.9');
});

test('planFor: tighten-ratelimit -> konservativ halbiert, Minimum 10', () => {
  const p = aa.planFor({ actionable: true, action: 'tighten-ratelimit', target: { service: 'web' } }, { currentRateLimit: 120 });
  assert.strictEqual(p.actionKind, 'tighten_ratelimit');
  assert.strictEqual(p.params.max, 60);
  const floor = aa.planFor({ actionable: true, action: 'tighten-ratelimit' }, { currentRateLimit: 12 });
  assert.strictEqual(floor.params.max, 10); // nicht unter Settings-Minimum
});

test('planFor: nicht-actionable Empfehlung -> manuell, keine Aktion', () => {
  const p = aa.planFor({ actionable: false, action: 'investigate-service' });
  assert.strictEqual(p.actionable, false);
  assert.strictEqual(p.actionKind, null);
});

// --- dryRun: führt NICHTS aus ---

test('dryRun: erzeugt Vorschau, wouldExecute=false, verändert die Blockliste NICHT', async () => {
  const beforeBlocked = Object.keys(blocklist.listBlocked()).length;
  const rec = { id: 'rec-1', actionable: true, action: 'block-confirmed-source', affectedService: 'web', confidence: 0.95, couldTakeWebsiteOffline: false, target: { ip: '203.0.113.50' } };
  const dr = await aa.dryRun(rec);
  assert.strictEqual(dr.wouldExecute, false);
  assert.strictEqual(dr.requiresApproval, true);
  assert.strictEqual(dr.actionKind, 'block_ip');
  assert.ok(dr.preview, 'Vorschau vorhanden');
  assert.strictEqual(dr.backupPlanned, true);
  assert.strictEqual(dr.healthcheckPlanned, true);
  assert.strictEqual(dr.rollbackPlanned, true);
  assert.match(dr.reachabilityRecheckPlan, /Rollback/);
  // Blockliste unverändert
  const afterBlocked = Object.keys(blocklist.listBlocked()).length;
  assert.strictEqual(afterBlocked, beforeBlocked, 'Blockliste unverändert');
  assert.strictEqual(blocklist.isBlocked('203.0.113.50'), false, 'IP NICHT gesperrt');
});

test('dryRun: tighten-ratelimit zeigt from->max in der Vorschau, ohne Änderung', async () => {
  const before = process.env.RATE_LIMIT_MAX_REQUESTS;
  const rec = { id: 'rec-2', actionable: true, action: 'tighten-ratelimit', affectedService: 'web', confidence: 0.6, couldTakeWebsiteOffline: false, target: { service: 'web' } };
  const dr = await aa.dryRun(rec, { currentRateLimit: 120 });
  assert.strictEqual(dr.wouldExecute, false);
  assert.strictEqual(dr.actionKind, 'tighten_ratelimit');
  assert.strictEqual(dr.params.max, 60);
  // Einstellung unverändert (Dry-Run)
  assert.strictEqual(process.env.RATE_LIMIT_MAX_REQUESTS, before);
});

test('dryRun: Allowlist-/Management-IP wird als geschützt markiert (kein Block-Vorschlag)', async () => {
  process.env.GUARD_ALLOWLIST = '198.51.100.0/24';
  // allowlist liest GUARD_ALLOWLIST; isAllowlisted sollte die IP matchen
  const rec = { id: 'rec-3', actionable: true, action: 'block-confirmed-source', affectedService: 'web', target: { ip: '198.51.100.7' } };
  const dr = await aa.dryRun(rec);
  assert.strictEqual(dr.protected, true);
  assert.strictEqual(dr.protectedReason, 'allowlist');
  delete process.env.GUARD_ALLOWLIST;
});

test('dryRun: nicht-actionable Empfehlung -> manueller Hinweis, keine Vorschau-Aktion', async () => {
  const dr = await aa.dryRun({ id: 'rec-4', actionable: false, action: 'investigate-service', affectedService: 'nginx' });
  assert.strictEqual(dr.actionable, false);
  assert.strictEqual(dr.manual, true);
  assert.strictEqual(dr.wouldExecute, false);
});

// --- Integration mit dem Advisor ---

test('dryRun über Advisor-Empfehlung: nie Ausführung, nie Website offline', async () => {
  const r = advisor.recommend({
    confirmedAttack: true, synRecv: 2000, newConnRatePerSec: 800,
    suspiciousSources: [{ ip: '203.0.113.9', hits: 500, confidence: 0.95 }],
  });
  for (const rec of r.recommendations) {
    const dr = await aa.dryRun(rec);
    assert.strictEqual(dr.wouldExecute, false);
    assert.strictEqual(dr.couldTakeWebsiteOffline, false);
  }
});
