'use strict';

/**
 * Sentinel Etappe 1c: Scenario-Katalog, Engine und Konfidenzmodell.
 * Deterministisch: feste Zeit, injizierte Quellen, keine Systemzugriffe.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const { SCENARIOS, resolveParams, describe: describeScenario, byId } = require('../server/lib/sentinel/scenarios');
const engine = require('../server/lib/sentinel/engine');
const confidence = require('../server/lib/sentinel/confidence');
const { makeEvent } = require('../server/lib/sentinel/eventModel');

const NOW = Date.parse('2026-12-31T15:00:00Z');
const ago = (sec) => NOW - sec * 1000;

const ALL_AVAILABLE = Object.fromEntries(
  ['sshd', 'auth', 'kernel-scan', 'nginx', 'mail', 'dashboard-auth'].map((id) => [id, { id, status: 'available', quality: 1, kind: 'lines', lines: [] }]),
);

function run(events, { sources = {}, env = {}, state = {}, isAllowlisted } = {}) {
  return engine.evaluate({ sources: { ...ALL_AVAILABLE, ...sources }, parsed: { events, quality: {} }, env, now: NOW, state, isAllowlisted });
}
const det = (r, id) => r.detections.filter((d) => d.scenarioId === id);

function sshFail(ip, port, sec = 60, hard = true) {
  return makeEvent({ source: 'sshd', kind: 'ssh-auth-failure', at: ago(sec), sourceIp: ip, user: 'root', service: 'ssh', attrs: { port, tags: [hard ? 'hard' : 'soft'] }, raw: `Failed password for root from ${ip} port ${port} ssh2` });
}
function http(ip, { method = 'GET', path = '/', status = 200, ua = 'Mozilla/5.0', tags = [], sec = 60 } = {}) {
  return makeEvent({ source: 'nginx', kind: 'http-request', at: ago(sec), sourceIp: ip, service: 'web', attrs: { method, path, status, userAgent: ua, tags }, raw: `${ip} "${method} ${path}" ${status}` });
}
function scan(ip, port, sec = 30) {
  return makeEvent({ source: 'kernel-scan', kind: 'scan-attempt', at: ago(sec), sourceIp: ip, service: 'firewall', attrs: { dstPort: port, proto: 'tcp' }, raw: `servnix-scan-attempt SRC=${ip} DPT=${port}` });
}
const times = (n, fn) => Array.from({ length: n }, (_, i) => fn(i));

/* ----------------------------------------------------------- Katalog */

test('Katalog: alle 16 geforderten Scenarios mit eindeutiger ID', () => {
  assert.strictEqual(SCENARIOS.length, 16);
  assert.strictEqual(new Set(SCENARIOS.map((s) => s.id)).size, 16);
});

test('Katalog: jedes Scenario hat ALLE Pflichtfelder', () => {
  for (const s of SCENARIOS) {
    const d = describeScenario(s, {});
    for (const f of ['id', 'name', 'description', 'affectedService', 'evidenceSource', 'threshold', 'windowSec', 'baseConfidence', 'severity', 'status', 'cooldownSec', 'dedup', 'allowedResponse', 'rollback']) {
      assert.ok(d[f] !== undefined && d[f] !== null && d[f] !== '', `${s.id}.${f}`);
    }
    assert.ok(Array.isArray(d.evidenceSource) && d.evidenceSource.length, s.id);
    assert.ok(d.threshold.value > 0 && d.windowSec > 0 && d.cooldownSec > 0, s.id);
    assert.ok(d.baseConfidence > 0 && d.baseConfidence <= 1, s.id);
    assert.ok(confidence.SEVERITIES.includes(d.severity), s.id);
    assert.ok(d.dedup.key.length >= 2 && d.dedup.description, s.id);
    assert.strictEqual(typeof s.evaluate, 'function', s.id);
    assert.ok(['implemented', 'partial'].includes(s.implementation), s.id);
  }
});

test('Katalog: keine erlaubte Reaktion ist eine Port-, Website-, Lockdown- oder Auto-Aktion', () => {
  const allowed = new Set(['observe', 'review', 'check_service', 'recommend:block_ip']);
  for (const s of SCENARIOS) for (const r of s.allowedResponse) assert.ok(allowed.has(r), `${s.id}: ${r}`);
});

test('Katalog: Schwellen fallen auf bestehende Guard-Werte zurueck, SENTINEL_* hat Vorrang', () => {
  const ssh = byId('SN-SSH-001');
  assert.strictEqual(resolveParams(ssh, {}).threshold, 8);
  assert.strictEqual(resolveParams(ssh, { GUARD_SSH_MAX_FAILURES: '12' }).threshold, 12);
  assert.strictEqual(resolveParams(ssh, { GUARD_SSH_MAX_FAILURES: '12', SENTINEL_SSH_MAX_FAILURES: '4' }).threshold, 4);
  assert.strictEqual(resolveParams(ssh, { GUARD_SSH_WINDOW_MINUTES: '30' }).windowSec, 1800);
  assert.strictEqual(resolveParams(ssh, { SENTINEL_SSH_MAX_FAILURES: 'abc' }).threshold, 8, 'ungueltig -> Standard');
});

/* ------------------------------------------------------------- SSH */

test('SN-SSH-001: feuert ab Schwelle, nicht darunter', () => {
  assert.strictEqual(det(run(times(7, (i) => sshFail('203.0.113.9', 1000 + i))), 'SN-SSH-001').length, 0);
  const d = det(run(times(8, (i) => sshFail('203.0.113.9', 1000 + i))), 'SN-SSH-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityKey, '203.0.113.9');
  assert.strictEqual(d[0].count, 8);
  assert.strictEqual(d[0].dedupKey, 'SN-SSH-001|203.0.113.9');
});

test('SN-SSH-001: weiche Indizien zaehlen nur einmal je Verbindung (wie Guard)', () => {
  const evs = [
    ...times(3, () => sshFail('203.0.113.9', 5000, 60, false)), // 3 weiche Zeilen, eine Verbindung -> 1
    sshFail('203.0.113.9', 5001), sshFail('203.0.113.9', 5001), // 2 harte -> 2
  ];
  assert.strictEqual(det(run(evs, { env: { SENTINEL_SSH_MAX_FAILURES: '3' } }), 'SN-SSH-001')[0].count, 3);
});

test('SN-SSH-001: Ereignisse ausserhalb des Zeitfensters zaehlen nicht', () => {
  const old = times(20, (i) => sshFail('203.0.113.9', 1000 + i, 700)); // 700 s > 600 s
  assert.strictEqual(det(run(old), 'SN-SSH-001').length, 0);
});

/* ------------------------------------------------------- Dashboard */

test('SN-DASH-001: gruppiert nach IP, sonst nach Benutzer', () => {
  const evs = times(5, () => makeEvent({ source: 'dashboard-auth', kind: 'dashboard-login-failure', at: ago(30), user: 'admin', service: 'dashboard', raw: 'x' }));
  const d = det(run(evs), 'SN-DASH-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityType, 'user');
  assert.strictEqual(d[0].entityKey, 'admin');
});

/* ----------------------------------------------------------- Scans */

test('SN-SCAN-001 / SN-SCAN-002: Portscan vs. Fruehwarnung ohne Doppelmeldung', () => {
  const many = times(15, (i) => scan('203.0.113.9', 1000 + i));
  const r1 = run(many);
  assert.strictEqual(det(r1, 'SN-SCAN-001').length, 1);
  assert.strictEqual(det(r1, 'SN-SCAN-002').length, 0, 'IP mit Portscan wird nicht zusaetzlich als Fruehwarnung gemeldet');
  const few = times(6, (i) => scan('198.51.100.4', 2000 + i));
  const r2 = run(few);
  assert.strictEqual(det(r2, 'SN-SCAN-001').length, 0);
  assert.strictEqual(det(r2, 'SN-SCAN-002').length, 1);
  assert.strictEqual(det(r2, 'SN-SCAN-002')[0].severity, 'low');
});

test('SN-SCAN-001: zaehlt verschiedene Ports, nicht Wiederholungen', () => {
  const repeated = times(40, () => scan('203.0.113.9', 22));
  assert.strictEqual(det(run(repeated), 'SN-SCAN-001').length, 0);
});

/* ------------------------------------------------------------- Web */

test('SN-WEB-001: 404- und Exploit-Anfragen', () => {
  const evs = [...times(15, () => http('203.0.113.9', { status: 404, path: '/x' })), ...times(5, () => http('203.0.113.9', { path: '/?id=1 union select', tags: ['sqli'] }))];
  const d = det(run(evs), 'SN-WEB-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].details.exploitPatterns, 5);
  assert.strictEqual(det(run(times(19, () => http('203.0.113.9', { status: 404 }))), 'SN-WEB-001').length, 0);
});

test('SN-WEB-002: verdaechtige/ungueltige Methoden; normale Methoden nie', () => {
  const normal = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'].flatMap((m) => times(5, () => http('203.0.113.9', { method: m })));
  assert.strictEqual(det(run(normal), 'SN-WEB-002').length, 0);
  const odd = [http('203.0.113.9', { method: 'TRACE' }), http('203.0.113.9', { method: 'PROPFIND' }), http('203.0.113.9', { method: 'INVALID' })];
  assert.strictEqual(det(run(odd), 'SN-WEB-002').length, 1);
});

test('SN-WEB-003: Scanner-UA und leerer UA, normaler Browser nie', () => {
  assert.strictEqual(det(run(times(10, () => http('203.0.113.9'))), 'SN-WEB-003').length, 0);
  const evs = [...times(3, () => http('203.0.113.9', { ua: 'sqlmap/1.7', tags: ['scanner-ua'] })), ...times(2, () => http('203.0.113.9', { ua: '-' }))];
  const d = det(run(evs), 'SN-WEB-003');
  assert.strictEqual(d.length, 1);
  assert.deepStrictEqual([d[0].details.scannerUserAgents, d[0].details.emptyUserAgents], [3, 2]);
});

test('SN-WEB-004: sensible Pfade inkl. Hinweis auf erfolgreiche Antworten', () => {
  const evs = [...times(4, () => http('203.0.113.9', { path: '/.env', status: 404, tags: ['sensitive-path'] })), http('203.0.113.9', { path: '/.git/config', status: 200, tags: ['sensitive-path'] })];
  const d = det(run(evs), 'SN-WEB-004');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].details.successfulResponses, 1, 'ein 200 auf .git/config ist ein wichtiges Indiz');
});

/* ---------------------------------------------------- Auth / Mail */

test('SN-AUTH-001: lokale PAM-Fehlversuche je Benutzer', () => {
  const evs = times(5, () => makeEvent({ source: 'auth', kind: 'sudo-auth-failure', at: ago(60), user: 'www-data', service: 'sudo', attrs: { targetUser: 'root' }, raw: 'pam_unix(sudo:auth): authentication failure' }));
  const d = det(run(evs), 'SN-AUTH-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityType, 'user');
  assert.deepStrictEqual(d[0].details.targetUsers, ['root']);
});

test('SN-MAIL-001: Dovecot-Versuchszahl (weight) wird beruecksichtigt', () => {
  const evs = [
    makeEvent({ source: 'mail', kind: 'mail-auth-failure', at: ago(60), sourceIp: '203.0.113.9', service: 'dovecot', attrs: { weight: 6 }, raw: 'auth failed, 6 attempts' }),
    makeEvent({ source: 'mail', kind: 'mail-auth-failure', at: ago(50), sourceIp: '203.0.113.9', service: 'postfix', attrs: { weight: 4 }, raw: 'SASL LOGIN authentication failed' }),
  ];
  const d = det(run(evs), 'SN-MAIL-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].count, 10);
});

/* ------------------------------------------------------- Netzwerk */

function connSrc(synRecv, talkers = [], at = NOW) {
  return { connections: { id: 'connections', status: 'available', kind: 'snapshot', quality: 0.9, snapshot: { at, synRecv, total: 500, talkers } } };
}

test('SN-NET-001: braucht zwei aufeinanderfolgende Stichproben ueber der Schwelle', () => {
  const state = {};
  engine.evaluate({ sources: { ...ALL_AVAILABLE, ...connSrc(200, [], ago(60)) }, parsed: { events: [] }, now: ago(60), state });
  const r1 = engine.evaluate({ sources: { ...ALL_AVAILABLE, ...connSrc(10, [], NOW) }, parsed: { events: [] }, now: NOW, state });
  assert.strictEqual(det(r1, 'SN-NET-001').length, 0, 'einzelne Spitze reicht nicht');
  const state2 = {};
  engine.evaluate({ sources: { ...ALL_AVAILABLE, ...connSrc(150, [], ago(60)) }, parsed: { events: [] }, now: ago(60), state: state2 });
  const r2 = engine.evaluate({ sources: { ...ALL_AVAILABLE, ...connSrc(160, [], NOW) }, parsed: { events: [] }, now: NOW, state: state2 });
  const d = det(r2, 'SN-NET-001');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityKey, 'host');
});

test('SN-NET-002: viele Verbindungen einer Quelle', () => {
  const r = run([], { sources: connSrc(0, [{ ip: '203.0.113.9', count: 150, ports: [443] }, { ip: '198.51.100.1', count: 20, ports: [443] }]) });
  const d = det(r, 'SN-NET-002');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityKey, '203.0.113.9');
  assert.deepStrictEqual(d[0].details.localPorts, [443]);
});

/* --------------------------------------------------- Drift-basierte */

function driftSrc(categories, status = 'available') {
  return { drift: { id: 'drift', status, kind: 'snapshot', quality: 1, reason: status === 'available' ? null : 'Keine Baseline', snapshot: { at: NOW, categories } } };
}

test('SN-NET-003 / SN-CFG-001: ohne Baseline ehrlich not_configured, keine Detections', () => {
  const r = run([], { sources: driftSrc({}, 'not_configured') });
  assert.strictEqual(r.scenarioStatus['SN-NET-003'].status, 'not_configured');
  assert.strictEqual(r.scenarioStatus['SN-CFG-001'].status, 'not_configured');
  assert.strictEqual(det(r, 'SN-NET-003').length + det(r, 'SN-CFG-001').length, 0);
});

test('SN-NET-003: neues Egress-Ziel gegenueber Baseline', () => {
  const r = run([], { sources: driftSrc({ egress: { baseline: true, capturedAt: 'x', added: [{ ip: '203.0.113.50', port: 4444 }], removed: [] } }) });
  const d = det(r, 'SN-NET-003');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityType, 'destinationIp');
  assert.strictEqual(r.scenarioStatus['SN-CFG-001'].status, 'not_configured', 'Egress-Baseline allein reicht fuer Konfig-Drift nicht');
});

test('SN-CFG-001: neuer Benutzer/SSH-Key = hoch, Port-Aenderung = mittel', () => {
  const r = run([], { sources: driftSrc({
    users: { baseline: true, added: [{ name: 'backdoor', uid: 0 }], removed: [] },
    sshKeys: { baseline: true, added: [], removed: [] },
    ports: { baseline: true, added: [{ proto: 'tcp', port: 4444, bind: '0.0.0.0:4444' }], removed: [] },
  }) });
  const d = det(r, 'SN-CFG-001');
  assert.strictEqual(d.length, 2);
  assert.strictEqual(d.find((x) => x.entityKey === 'users').severity, 'high');
  assert.strictEqual(d.find((x) => x.entityKey === 'ports').severity, 'medium');
});

/* ------------------------------------------------- Messungen */

test('SN-WEB-005: nur zwei Fehlschlaege IN FOLGE zaehlen', () => {
  const mk = (h) => ({ webchecks: { id: 'webchecks', status: 'available', kind: 'snapshot', quality: 1, snapshot: { at: NOW, url: 'https://example.org', history: h } } });
  assert.strictEqual(det(run([], { sources: mk([{ at: ago(600), http: 'critical', tls: 'ok' }, { at: NOW, http: 'ok', tls: 'ok' }]) }), 'SN-WEB-005').length, 0);
  const d = det(run([], { sources: mk([{ at: ago(600), http: 'critical', tls: 'ok' }, { at: NOW, http: 'ok', tls: 'critical' }]) }), 'SN-WEB-005');
  assert.strictEqual(d.length, 1);
  assert.strictEqual(d[0].entityKey, 'example.org');
  assert.ok(d[0].confidence > 0.8, 'direkte Messung -> hohe Konfidenz');
});

test('SN-SVC-001: je fehlgeschlagener Unit eine Detection', () => {
  const r = run([], { sources: { 'failed-units': { id: 'failed-units', status: 'available', kind: 'snapshot', quality: 1, snapshot: { at: NOW, units: ['nginx.service', 'node64-f2b.service'] } } } });
  assert.deepStrictEqual(det(r, 'SN-SVC-001').map((d) => d.entityKey), ['nginx.service', 'node64-f2b.service']);
});

/* --------------------------------------------------- Ehrlicher Status */

test('Status: Scenario ohne verfuegbare Quelle wird nicht ausgewertet - Grund wird weitergereicht', () => {
  const r = run(times(20, (i) => sshFail('203.0.113.9', i)), { sources: { sshd: { id: 'sshd', status: 'unavailable', reason: 'Keine SSH-Logquelle lesbar', kind: 'lines', lines: [] } } });
  assert.strictEqual(r.scenarioStatus['SN-SSH-001'].status, 'unavailable');
  assert.match(r.scenarioStatus['SN-SSH-001'].reason, /SSH-Logquelle/);
  assert.strictEqual(det(r, 'SN-SSH-001').length, 0, 'keine Detection ohne nutzbare Quelle');
});

test('Status: leere, aber verfuegbare Quellen -> aktiv mit 0 Treffern (echter Ruhezustand)', () => {
  const r = run([]);
  assert.strictEqual(r.detections.length, 0);
  assert.strictEqual(r.scenarioStatus['SN-SSH-001'].status, 'active');
  assert.strictEqual(r.scenarioStatus['SN-SSH-001'].findings, 0);
  assert.strictEqual(r.scenarioStatus['SN-NET-002'].status, 'unavailable', 'connections nicht gelesen -> nicht "aktiv"');
});

test('Engine: ein fehlerhaftes Scenario stoppt die anderen nicht', () => {
  const sc = byId('SN-WEB-002');
  const orig = sc.evaluate;
  sc.evaluate = () => { throw new Error('kaputt'); };
  try {
    const r = run(times(8, (i) => sshFail('203.0.113.9', i)));
    assert.strictEqual(r.scenarioStatus['SN-WEB-002'].status, 'error');
    assert.strictEqual(det(r, 'SN-SSH-001').length, 1);
  } finally { sc.evaluate = orig; }
});

test('Engine: Allowlist- und LAN-Quellen werden markiert (nicht versteckt)', () => {
  const evs = [...times(8, (i) => sshFail('192.168.178.20', i)), ...times(8, (i) => sshFail('203.0.113.9', 100 + i))];
  const r = run(evs, { isAllowlisted: (ip) => ip === '203.0.113.9' });
  const lan = det(r, 'SN-SSH-001').find((d) => d.entityKey === '192.168.178.20');
  const allow = det(r, 'SN-SSH-001').find((d) => d.entityKey === '203.0.113.9');
  assert.strictEqual(lan.privateSource, true);
  assert.strictEqual(allow.allowlisted, true);
});

test('Engine: Lookback je Quelle deckt das groesste Fenster ab', () => {
  const lb = engine.lookbackMinutes({});
  assert.strictEqual(lb.sshd, 11);
  assert.strictEqual(lb['kernel-scan'], 11, 'SN-SCAN-002 braucht 10 min');
  assert.strictEqual(engine.lookbackMinutes({ GUARD_SSH_WINDOW_MINUTES: '30' }).sshd, 31);
});

/* -------------------------------------------------------- Konfidenz */

test('Konfidenz: deterministisch, Schwelle 0,70, doppelte Schwelle 1,00, Obergrenze 0,95', () => {
  assert.strictEqual(confidence.strengthOf(8, 8), 0.7);
  assert.strictEqual(confidence.strengthOf(16, 8), 1);
  assert.strictEqual(confidence.strengthOf(1000, 8), 1);
  const a = confidence.score({ baseConfidence: 0.8, count: 12, threshold: 8, sourceQuality: 1 });
  const b = confidence.score({ baseConfidence: 0.8, count: 12, threshold: 8, sourceQuality: 1 });
  assert.deepStrictEqual(a, b, 'gleiche Eingabe -> gleiches Ergebnis');
  assert.strictEqual(a.value, 0.68); // 0.8 × 0.85 × 1
  const capped = confidence.score({ baseConfidence: 1, count: 100, threshold: 1, mode: 'measured', sourceQuality: 1 });
  assert.strictEqual(capped.value, 0.95);
  assert.ok(capped.breakdown.some((f) => f.factor === 'cap'));
});

test('Konfidenz: Quellenqualitaet senkt die Konfidenz und steht in der Aufschluesselung', () => {
  const full = confidence.score({ baseConfidence: 0.8, count: 16, threshold: 8, sourceQuality: 1 });
  const fallback = confidence.score({ baseConfidence: 0.8, count: 16, threshold: 8, sourceQuality: 0.85 });
  assert.ok(fallback.value < full.value);
  assert.deepStrictEqual(fallback.breakdown.map((f) => f.factor), ['baseConfidence', 'strength', 'sourceQuality']);
});

test('Schweregrad: Eskalation ab 4× Schwelle, begrenzt durch maxSeverity', () => {
  assert.strictEqual(confidence.severityFor({ severity: 'medium', maxSeverity: 'high', count: 31, threshold: 8 }), 'medium');
  assert.strictEqual(confidence.severityFor({ severity: 'medium', maxSeverity: 'high', count: 32, threshold: 8 }), 'high');
  assert.strictEqual(confidence.severityFor({ severity: 'high', maxSeverity: 'high', count: 999, threshold: 8 }), 'high', 'nie ueber maxSeverity');
  assert.strictEqual(confidence.severityFor({ severity: 'low', maxSeverity: 'medium', count: 999, threshold: 1, mode: 'measured' }), 'low', 'Messungen eskalieren nicht ueber Zaehler');
  const d = det(run(times(32, (i) => sshFail('203.0.113.9', i))), 'SN-SSH-001')[0];
  assert.strictEqual(d.severity, 'high');
});
