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

  // Deaktivierte Firewall bleibt ein echtes Finding (Abzug).
  assert.ok(result.findings.some((f) => /Keine aktive Firewall/.test(f)));
  // fail2ban "nicht installiert" ist ein optionaler, fehlender Layer -> als
  // missing_tool gemeldet, aber NICHT als Konfigurationslücke abgewertet
  // (Servnix Guard uebernimmt den SSH-Bruteforce-Schutz). Der Check selbst ist
  // messbar, daher bleibt die Abdeckung vollstaendig.
  assert.ok(result.classifiedFindings.some((f) => f.id === 'fail2ban-missing' && f.type === 'missing_tool'));
  assert.equal(result.findings.some((f) => /fail2ban/.test(f)), false);
  assert.equal(result.assessmentStatus, 'complete');
});

// --- Klassifizierung, Priorisierung, Vergleich -------------------------------

const { compareScans, sortFindings, bucketOf } = require('../server/lib/score');
const cf = (r, id) => r.classifiedFindings.find((f) => f.id === id);

test('jedes klassifizierte Finding traegt die geforderten Metadaten', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: false };
  scan.dependencies = { npm: { available: true, total: 2 } };
  const r = computeScore(scan);
  assert.ok(r.classifiedFindings.length > 0);
  for (const f of r.classifiedFindings) {
    for (const k of ['id', 'category', 'severity', 'type', 'source', 'checkedAt', 'recommendation', 'text']) {
      assert.ok(f[k] != null && f[k] !== '', `${f.id} hat ${k}`);
    }
    assert.ok(['active_attack', 'config_gap', 'missing_tool', 'not_configured', 'not_available'].includes(f.type));
    assert.ok([1, 2, 3, 4].includes(f.bucket));
  }
});

test('kein Pruefziel: TLS/HTTP/Web sind not_configured, nicht kritisch, Bucket 4', () => {
  const scan = completeScan();
  scan.ssl = { reachable: false }; scan.headers = { reachable: false }; scan.webVulnerabilities = { reachable: false };
  const r = computeScore(Object.assign(scan, { targetConfigured: false }));
  for (const id of ['tls-unverified', 'headers-unverified', 'web-unverified']) {
    const f = cf(r, id);
    assert.ok(f, id);
    assert.equal(f.type, 'not_configured');
    assert.equal(f.severity, 'info');
    assert.equal(f.bucket, 4);
  }
  assert.equal(r.scoreOutOf10, 10, 'nicht konfigurierte Checks druecken den Score nicht');
});

test('Pruefziel gesetzt aber nicht erreichbar: not_available (kein aktiver Angriff)', () => {
  const scan = completeScan();
  scan.webVulnerabilities = { reachable: false };
  const r = computeScore(Object.assign(scan, { targetConfigured: true }));
  const f = cf(r, 'web-unverified');
  assert.equal(f.type, 'not_available');
  assert.notEqual(f.type, 'active_attack');
});

test('roter HTTP-Check ohne Pruefziel zaehlt NICHT als Web-Konfigurationsluecke', () => {
  const scan = completeScan();
  scan.headers = { reachable: false }; scan.webVulnerabilities = { reachable: false };
  const r = computeScore(Object.assign(scan, { targetConfigured: false }));
  const web = r.classifiedFindings.filter((f) => f.category === 'web' || f.category === 'headers');
  assert.ok(web.length > 0);
  assert.ok(web.every((f) => f.type !== 'config_gap'));
});

test('Firewall-Status nicht pruefbar: not_available, keine Abwertung', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: null }; scan.firewall.ufw = { active: null };
  const r = computeScore(scan);
  const f = cf(r, 'fw-engine-unknown');
  assert.equal(f.type, 'not_available');
  assert.equal(f.severity, 'info');
});

test('erreichbarer Endpunkt mit fehlendem Header: echtes config_gap, senkt Score', () => {
  const good = computeScore(completeScan());
  const scan = completeScan();
  scan.headers = { reachable: true, findings: [{ name: 'CSP', present: false }, { name: 'HSTS', present: false }] };
  const bad = computeScore(scan);
  const f = cf(bad, 'header-csp');
  assert.ok(f && f.type === 'config_gap');
  assert.ok(bad.scoreOutOf10 < good.scoreOutOf10);
});

test('kritischer UID-0-Account: Schweregrad critical mit Beweis', () => {
  const scan = completeScan();
  scan.system = { unexpectedRootAccounts: ['backdoor'] };
  const r = computeScore(scan);
  const f = cf(r, 'sys-root-accounts');
  assert.equal(f.severity, 'critical');
  assert.deepEqual(f.evidence, ['backdoor']);
});

test('classifiedFindings sind nach Prioritaet (Bucket 1->4) sortiert', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: false };
  scan.firewall.ddos = { synCookiesOn: false, rpFilterOn: true, redirectsOff: true };
  scan.ssl = { reachable: false }; scan.headers = { reachable: false }; scan.webVulnerabilities = { reachable: false };
  scan.dependencies = { npm: { available: true, total: 1 } };
  const r = computeScore(Object.assign(scan, { targetConfigured: false }));
  const buckets = r.classifiedFindings.map((f) => f.bucket);
  assert.deepEqual(buckets, buckets.slice().sort((a, b) => a - b));
  assert.equal(buckets[0], 2, 'hoechste vorhandene Prioritaet zuerst (keine Firewall -> high config)');
});

test('bucketOf ordnet die vier Prioritaetsklassen korrekt zu', () => {
  assert.equal(bucketOf({ type: 'active_attack', severity: 'high' }), 1);
  assert.equal(bucketOf({ type: 'config_gap', severity: 'high' }), 2);
  assert.equal(bucketOf({ type: 'config_gap', severity: 'medium' }), 3);
  assert.equal(bucketOf({ type: 'not_configured', severity: 'info' }), 4);
  assert.equal(bucketOf({ type: 'missing_tool', severity: 'info' }), 4);
});

test('compareScans: Score steigt nach behobenem Finding, Grund nennt es', () => {
  const prev = (() => { const s = completeScan(); s.firewall.servnix = { active: false }; return computeScore(s); })();
  const curr = computeScore(completeScan());
  const c = compareScans(prev, curr);
  assert.equal(c.available, true);
  assert.ok(c.delta > 0);
  assert.equal(c.direction, 'gestiegen');
  assert.ok(c.resolved.some((f) => f.id === 'fw-none'));
});

test('compareScans: Score faellt mit neuem Finding wird begruendet', () => {
  const prev = computeScore(completeScan());
  const curr = (() => { const s = completeScan(); s.dependencies = { npm: { available: true, total: 5 } }; return computeScore(s); })();
  const c = compareScans(prev, curr);
  assert.ok(c.delta < 0);
  assert.equal(c.direction, 'gefallen');
  assert.ok(/deps-npm/.test(c.reason));
});

test('compareScans ohne Vorscan: nicht verfuegbar', () => {
  assert.equal(compareScans(null, computeScore(completeScan())).available, false);
});

test('sortFindings ist ohne Seiteneffekt', () => {
  const input = [
    { id: 'b', type: 'not_configured', severity: 'info', bucket: 4 },
    { id: 'a', type: 'config_gap', severity: 'high', bucket: 2 },
  ];
  const out = sortFindings(input);
  assert.equal(out[0].id, 'a');
  assert.equal(input[0].id, 'b');
});

test('summary trennt echte Probleme von nicht messbaren Checks', () => {
  const scan = completeScan();
  scan.firewall.servnix = { active: false };
  scan.ssl = { reachable: false };
  const r = computeScore(Object.assign(scan, { targetConfigured: false }));
  assert.ok(r.summary.highConfig >= 1, 'fehlende Firewall zaehlt als hohe Luecke');
  assert.ok(r.summary.notMeasured >= 1, 'nicht erreichbares TLS zaehlt als nicht messbar');
});
