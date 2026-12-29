'use strict';

const test = require('node:test');
const assert = require('node:assert');
const adv = require('../server/lib/availabilityAdvisor');

// --- Grundregeln: read-only, nie Auto, nie Web sperren, nie Auto-Emergency ---

test('advisor: jede Empfehlung ist read-only (auto:false) und braucht Freigabe', () => {
  const r = adv.recommend({ synRecv: 2000, newConnRatePerSec: 800, confirmedAttack: true });
  assert.ok(r.recommendations.length > 0);
  for (const rec of r.recommendations) {
    assert.strictEqual(rec.auto, false);
    assert.strictEqual(rec.requiresApproval, true);
  }
});

test('advisor: Emergency-Lockdown wird NIE empfohlen', () => {
  const r = adv.recommend({ synRecv: 999999, newConnRatePerSec: 999999, cpuPct: 100, confirmedAttack: true });
  assert.strictEqual(r.autoEmergencyBlocked, true);
  for (const rec of r.recommendations) {
    assert.notStrictEqual(rec.action, 'emergency-lockdown');
    assert.strictEqual(rec.couldTakeWebsiteOffline, false); // nichts legt die Seite lahm
  }
});

test('advisor: Pflichtfelder pro Empfehlung vorhanden', () => {
  const r = adv.recommend({ synRecv: 1500, newConnRatePerSec: 600 });
  const rec = r.recommendations[0];
  for (const f of ['reason', 'evidence', 'confidence', 'affectedService', 'expectedImpact', 'couldTakeWebsiteOffline', 'expirySec', 'hasBackup', 'hasRollback']) {
    assert.ok(Object.prototype.hasOwnProperty.call(rec, f), 'fehlt: ' + f);
  }
  assert.ok(Array.isArray(rec.evidence));
  assert.ok(rec.confidence >= 0 && rec.confidence <= 1);
});

// --- Last -> Rate-Limit verschärfen (Web bleibt erreichbar) ---

test('advisor: erhöhte Last empfiehlt Rate-Limit, nie Website-Block', () => {
  const r = adv.recommend({ synRecv: 700, newConnRatePerSec: 250, cpuPct: 85 });
  const tighten = r.recommendations.find((x) => x.action === 'tighten-ratelimit');
  assert.ok(tighten, 'tighten-ratelimit erwartet');
  assert.strictEqual(tighten.affectedService, 'web');
  assert.strictEqual(tighten.couldTakeWebsiteOffline, false);
  assert.ok(!r.recommendations.some((x) => x.action === 'block-website'));
});

// --- Nur klar erkannte Quellen sperren; gemeinsame Provider-IP schützen ---

test('advisor: nur bestätigte Quelle (hohe Konfidenz) wird zur Sperre empfohlen', () => {
  const r = adv.recommend({
    confirmedAttack: true, synRecv: 1500, newConnRatePerSec: 600,
    suspiciousSources: [
      { ip: '203.0.113.5', hits: 400, confidence: 0.95 },  // bestaetigt
      { ip: '198.51.100.7', hits: 20, confidence: 0.4 },    // zu niedrig -> ignoriert
    ],
  });
  const blocks = r.recommendations.filter((x) => x.action === 'block-confirmed-source');
  assert.strictEqual(blocks.length, 1);
  assert.strictEqual(blocks[0].evidence.some((e) => e.includes('203.0.113.5')), true);
  assert.strictEqual(blocks[0].couldTakeWebsiteOffline, false);
});

test('advisor: gemeinsame Provider-IP wird NICHT zur Sperre empfohlen', () => {
  const r = adv.recommend({
    confirmedAttack: true, synRecv: 1500, newConnRatePerSec: 600,
    suspiciousSources: [{ ip: '100.64.0.1', hits: 500, confidence: 0.99, shared: true }],
  });
  assert.ok(!r.recommendations.some((x) => x.action === 'block-confirmed-source'));
  const review = r.recommendations.find((x) => x.action === 'review-shared-source');
  assert.ok(review, 'review-shared-source erwartet');
  assert.match(review.reason, /Provider-IP/);
});

// --- Verfügbarkeitsrisiken: voller Datenträger, ausgefallener Dienst ---

test('advisor: voller Datenträger -> Logrotation empfehlen', () => {
  const r = adv.recommend({ diskPct: 96 });
  const disk = r.recommendations.find((x) => x.action === 'rotate-logs-free-disk');
  assert.ok(disk);
  assert.ok(disk.confidence >= 0.9);
  assert.strictEqual(disk.couldTakeWebsiteOffline, false);
});

test('advisor: ausgefallener öffentlicher Dienst -> priorisierte Untersuchung', () => {
  const r = adv.recommend({ failedServices: [{ unit: 'nginx', public: true }] });
  const svc = r.recommendations.find((x) => x.action === 'investigate-service');
  assert.ok(svc);
  assert.strictEqual(svc.affectedService, 'nginx');
  assert.match(svc.expectedImpact, /oeffentlich|priorisieren/i);
});

test('advisor: ruhiger Betrieb -> keine (oder nur unkritische) Empfehlungen, nichts automatisch', () => {
  const r = adv.recommend({ cpuPct: 10, synRecv: 0, newConnRatePerSec: 5 });
  assert.strictEqual(r.profile, 'normal');
  for (const rec of r.recommendations) assert.strictEqual(rec.auto, false);
});
