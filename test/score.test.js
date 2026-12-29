'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { computeScore } = require('../server/lib/score');

function completeScan() {
  return {
    firewall: {
      servnix: { active: true, defaultDeny: true, rateLimiting: true },
      ddos: { synCookiesOn: true, rpFilterOn: true, redirectsOff: true },
      fail2ban: { available: true, running: true, jails: ['sshd'] },
      ports: { available: true, unexpectedCount: 0 },
    },
    ssl: { reachable: true, grade: 'A+' },
    headers: { reachable: true, findings: [{ name: 'CSP', present: true }, { name: 'HSTS', present: true }] },
    dependencies: { npm: { available: true, total: 0 }, pip: { available: false } },
    system: { unexpectedRootAccounts: [] },
    webVulnerabilities: { reachable: true, findings: [] },
  };
}

test('vollstaendig gemessener Scan kann 10/10 erreichen und hat 100% Abdeckung', () => {
  const result = computeScore(completeScan());

  assert.equal(result.scoreOutOf10, 10);
  assert.equal(result.coveragePercent, 100);
  assert.equal(result.assessmentStatus, 'complete');
  assert.equal(result.complete, true);
  assert.deepEqual(result.unverified, []);
});

test('nicht erreichbare Endpunkte werden nicht als echte Schwachstelle gewertet', () => {
  const scan = completeScan();
  scan.ssl = { reachable: false, error: 'connection refused' };
  scan.headers = { reachable: false, error: 'timeout' };
  scan.webVulnerabilities = { reachable: false, error: 'timeout' };

  const result = computeScore(scan);

  assert.equal(result.scoreOutOf10, 10);
  assert.equal(result.assessmentStatus, 'partial');
  assert.ok(result.coveragePercent < 100);
  assert.ok(result.unverified.some((f) => f.category === 'ssl'));
  assert.ok(result.unverified.some((f) => f.category === 'headers'));
  assert.ok(result.unverified.some((f) => f.category === 'web'));
  assert.equal(result.findings.some((f) => /nicht erreichbar/.test(f)), false);
});

test('Firewall ohne Berechtigung ist unverified statt falscher fehlender Firewall', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: null, permissionDenied: true };
  scan.firewall.ufw = { active: null, permissionDenied: true };

  const result = computeScore(scan);

  assert.equal(result.parts.firewall.status, 'partial');
  assert.ok(result.unverified.some((f) => f.category === 'firewall' && /nicht pruefbar/.test(f.reason)));
  assert.equal(result.findings.some((f) => /Keine aktive Firewall/.test(f)), false);
});

test('Nicht messbarer Scan liefert keinen erfundenen Null- oder Gruen-Score', () => {
  const result = computeScore({});

  assert.equal(result.scoreOutOf10, null);
  assert.equal(result.totalMax, 0);
  assert.equal(result.coveragePercent, 0);
  assert.equal(result.assessmentStatus, 'not_assessable');
  assert.ok(result.unverified.length >= 6);
});

test('Eine nachweislich deaktivierte Firewall bleibt ein echtes Finding', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: false };
  scan.firewall.ddos = { synCookiesOn: true, rpFilterOn: true, redirectsOff: true };
  scan.firewall.fail2ban = { available: false };

  const result = computeScore(scan);

  assert.ok(result.findings.some((f) => /Keine aktive Firewall/.test(f)));
  assert.ok(result.findings.some((f) => /fail2ban/.test(f)));
  assert.equal(result.assessmentStatus, 'complete');
});
