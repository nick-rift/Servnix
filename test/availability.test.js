'use strict';

const test = require('node:test');
const assert = require('node:assert');
const av = require('../server/lib/availabilityMode');

// --- Selbstausschlussschutz: Dienste getrennt, Web nie über Management-Allowlist ---

test('policyFor: öffentliche Dienste werden NIE von der Management-Allowlist blockiert', () => {
  for (const profile of av.PROFILES) {
    const web = av.policyFor(profile, 'web');
    assert.strictEqual(web.managementAllowlistApplies, false, `web/${profile}`);
    const mail = av.policyFor(profile, 'mail');
    assert.strictEqual(mail.managementAllowlistApplies, false, `mail/${profile}`);
  }
  // Management-Dienste dürfen
  assert.strictEqual(av.policyFor('emergency', 'ssh').managementAllowlistApplies, true);
  assert.strictEqual(av.managementAllowlistAppliesTo('web'), false);
  assert.strictEqual(av.managementAllowlistAppliesTo('ssh'), true);
});

test('policyFor: IPv4 und IPv6 werden immer gleich behandelt', () => {
  for (const profile of av.PROFILES) {
    for (const svc of av.SERVICES) {
      const p = av.policyFor(profile, svc);
      assert.strictEqual(p.ipv4, true);
      assert.strictEqual(p.ipv6, true);
    }
  }
});

test('policyFor: bestehende Verbindungen werden nicht abgebrochen', () => {
  for (const profile of av.PROFILES) {
    assert.strictEqual(av.policyFor(profile, 'web').keepEstablished, true);
  }
});

test('policyFor: ATTACK hält Port 80/443 offen und sperrt nur bestätigte Muster', () => {
  const web = av.policyFor('attack', 'web');
  assert.strictEqual(web.blockMode, 'confirmed-only');
  assert.deepStrictEqual(web.keepPortsOpen, [80, 443]);
  assert.strictEqual(web.prioritizeStatic, true);
});

test('policyFor: EMERGENCY sperrt öffentliche Dienste NICHT pauschal (nur Management per Allowlist)', () => {
  const web = av.policyFor('emergency', 'web');
  assert.strictEqual(web.blockMode, 'confirmed-only');     // Web NICHT lockdown
  const ssh = av.policyFor('emergency', 'ssh');
  assert.strictEqual(ssh.blockMode, 'lockdown');           // Management darf lockdown
  assert.strictEqual(web.requiresExplicitApproval, true);
  assert.strictEqual(web.autoRollback, true);
  assert.strictEqual(web.hasExpiry, true);
});

test('policyFor: unbekanntes Profil/Dienst wirft (fail-closed)', () => {
  assert.throws(() => av.policyFor('nuke', 'web'));
  assert.throws(() => av.policyFor('attack', 'unknown'));
});

// --- Empfehlung: monitor-first, nie Auto-Emergency ---

test('recommendProfile: normale Besucher während eines Angriffs -> kein Pauschal-Lockdown', () => {
  // hohe Last, aber Webseite erreichbar und kein bestaetigter Angriff
  const r = av.recommendProfile({ newConnRatePerSec: 250, synRecv: 600, cpuPct: 85, websiteReachable: true });
  assert.strictEqual(r.profile, 'elevated');  // nur verschaerfen, nicht sperren
  assert.notStrictEqual(r.profile, 'emergency');
});

test('recommendProfile: klar erkannter Angriff -> attack (nicht emergency)', () => {
  const r = av.recommendProfile({ confirmedAttack: true, synRecv: 2000, newConnRatePerSec: 800 });
  assert.strictEqual(r.profile, 'attack');
  assert.strictEqual(r.autoEmergencyBlocked, true);
});

test('recommendProfile: EMERGENCY wird NIE automatisch empfohlen', () => {
  // Selbst bei extremsten Signalen bleibt die Empfehlung <= attack
  const r = av.recommendProfile({ confirmedAttack: true, synRecv: 999999, newConnRatePerSec: 999999, cpuPct: 100 });
  assert.ok(av.PROFILE_RANK[r.profile] <= av.PROFILE_RANK.attack);
});

test('recommendProfile: keine Signale -> normal', () => {
  assert.strictEqual(av.recommendProfile({}).profile, 'normal');
});

// --- Emergency-Schutz: nie automatisch, Offline-Prüfung ---

test('canAutoApply: emergency darf nicht automatisch angewandt werden', () => {
  assert.strictEqual(av.canAutoApply('normal'), true);
  assert.strictEqual(av.canAutoApply('elevated'), true);
  assert.strictEqual(av.canAutoApply('attack'), true);
  assert.strictEqual(av.canAutoApply('emergency'), false);
});

test('wouldTakeWebsiteOffline: erkennt, dass ein voller Lockdown die Webseite offline nähme', () => {
  assert.strictEqual(av.wouldTakeWebsiteOffline('emergency', { scope: 'all', websiteReachable: true }), true);
  // auf Management beschränkt -> Webseite bleibt online
  assert.strictEqual(av.wouldTakeWebsiteOffline('emergency', { scope: 'management', websiteReachable: true }), false);
  // kein Emergency -> irrelevant
  assert.strictEqual(av.wouldTakeWebsiteOffline('attack', { scope: 'all' }), false);
});
