'use strict';

/**
 * Sentinel Etappe 1d: Incidents, Deduplizierung, Cooldown, Triage und der
 * Sicherheitsfilter fuer Empfehlungen (no-auto-action, geschuetzte Ports).
 */

const { test } = require('node:test');
const assert = require('node:assert');

const incidents = require('../server/lib/sentinel/incidents');
const safety = require('../server/lib/sentinel/safety');
const { SCENARIOS, byId } = require('../server/lib/sentinel/scenarios');
const correlation = require('../server/lib/correlation');

const NOW = Date.parse('2026-12-31T15:00:00Z');
let SEQ = 0;
const newId = () => `inc-${++SEQ}`;

function detection(over = {}) {
  const d = {
    scenarioId: 'SN-SSH-001', dedupKey: 'SN-SSH-001|203.0.113.9', entityType: 'sourceIp', entityKey: '203.0.113.9',
    affectedService: 'ssh', severity: 'high', confidence: 0.8, confidenceBreakdown: [], count: 10, threshold: 8, windowSec: 600,
    firstAt: NOW - 300000, lastAt: NOW - 10000, evidence: [{ at: 'x', source: 'sshd', line: 'Failed password for root from 203.0.113.9 port 1 ssh2' }],
    details: {}, sources: [{ id: 'sshd', status: 'available' }], allowlisted: false, privateSource: false, ...over,
  };
  d.dedupKey = `${d.scenarioId}|${d.entityKey}`;
  d.recommendation = safety.recommend(d, byId(d.scenarioId), {});
  return d;
}

/** Mini-Store: haelt Incidents wie die DB (juengster je dedupKey). */
function memStore() {
  const all = [];
  return {
    all,
    findLatest: (key) => [...all].reverse().find((i) => i.dedupKey === key) || null,
    apply(ops) {
      for (const { op, incident } of ops) {
        if (op === 'open') all.push(incident);
        else { const idx = all.findIndex((i) => i.incidentId === incident.incidentId); all[idx] = incident; }
      }
    },
  };
}
const cooldownOf = (id) => byId(id).cooldownSec;

/* ----------------------------------------------------------- Dedup */

test('Dedup: gleiche Detection in mehreren Laeufen -> EIN Incident, aktualisiert', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  const r2 = incidents.reconcile({ detections: [detection({ count: 14 })], findLatest: st.findLatest, cooldownOf, now: NOW + 60000, newId });
  assert.strictEqual(r2.ops[0].op, 'update');
  st.apply(r2.ops);
  const r3 = incidents.reconcile({ detections: [detection({ count: 9 })], findLatest: st.findLatest, cooldownOf, now: NOW + 120000, newId });
  st.apply(r3.ops);
  assert.strictEqual(st.all.length, 1);
  const inc = st.all[0];
  assert.strictEqual(inc.detections, 3);
  assert.strictEqual(inc.lastCount, 9, 'Zaehler im aktuellen Fenster, nicht kumulativ');
  assert.strictEqual(inc.peakCount, 14);
});

test('Dedup: verschiedene Entitaeten -> getrennte Incidents', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection(), detection({ entityKey: '198.51.100.4' })], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  assert.strictEqual(st.all.length, 2);
});

test('Dedup: Schweregrad wird nie automatisch gesenkt; Eskalation erzeugt Audit', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection({ scenarioId: 'SN-WEB-001', severity: 'medium' })], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  const up = incidents.reconcile({ detections: [detection({ scenarioId: 'SN-WEB-001', severity: 'high' })], findLatest: st.findLatest, cooldownOf, now: NOW + 1000, newId });
  assert.strictEqual(up.ops[0].audit.type, 'sentinel-incident-escalated');
  st.apply(up.ops);
  const down = incidents.reconcile({ detections: [detection({ scenarioId: 'SN-WEB-001', severity: 'medium' })], findLatest: st.findLatest, cooldownOf, now: NOW + 2000, newId });
  assert.strictEqual(down.ops[0].incident.severity, 'high');
  assert.strictEqual(down.ops[0].audit, null, 'keine Audit-Flut bei normalen Updates');
});

/* --------------------------------------------------------- Cooldown */

test('Cooldown: nach "resolved" wird im Cooldown unterdrueckt (sichtbar gezaehlt)', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  const t = incidents.transition(st.all[0], 'resolved', { now: NOW + 1000 });
  st.apply([{ op: 'update', incident: t.incident }]);
  const r = incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW + 60000, newId });
  assert.strictEqual(r.ops[0].op, 'suppress');
  st.apply(r.ops);
  assert.strictEqual(st.all.length, 1, 'kein neuer Incident im Cooldown');
  assert.strictEqual(st.all[0].suppressed, 1);
  assert.strictEqual(st.all[0].status, 'resolved');
});

test('Cooldown: nach Ablauf oeffnet ein neuer Incident mit Verweis auf den alten', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  st.apply([{ op: 'update', incident: incidents.transition(st.all[0], 'false_positive', { now: NOW }).incident }]);
  const later = NOW + (byId('SN-SSH-001').cooldownSec + 1) * 1000;
  const r = incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: later, newId });
  assert.strictEqual(r.ops[0].op, 'open');
  assert.strictEqual(r.ops[0].incident.reopenedFrom, st.all[0].incidentId);
});

test('Cooldown: "acknowledged" bleibt offen und wird weiter aktualisiert', () => {
  const st = memStore();
  st.apply(incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW, newId }).ops);
  st.apply([{ op: 'update', incident: incidents.transition(st.all[0], 'acknowledged', { now: NOW }).incident }]);
  const r = incidents.reconcile({ detections: [detection()], findLatest: st.findLatest, cooldownOf, now: NOW + 1000, newId });
  assert.strictEqual(r.ops[0].op, 'update');
  assert.strictEqual(r.ops[0].incident.status, 'acknowledged');
});

/* ------------------------------------------------------------ Triage */

test('Triage: erlaubte und verbotene Uebergaenge, closedAt', () => {
  const base = incidents.reconcile({ detections: [detection()], findLatest: () => null, cooldownOf, now: NOW, newId }).ops[0].incident;
  const res = incidents.transition(base, 'resolved', { now: NOW, actor: 'admin' });
  assert.strictEqual(res.ok, true);
  assert.ok(res.incident.closedAt);
  assert.strictEqual(res.audit.type, 'sentinel-incident-status');
  assert.ok(res.audit.evidence.includes('by=admin'));
  assert.strictEqual(incidents.transition(res.incident, 'acknowledged').ok, false, 'resolved -> acknowledged nicht erlaubt');
  const reopened = incidents.transition(res.incident, 'open', { now: NOW });
  assert.strictEqual(reopened.incident.closedAt, null);
  assert.strictEqual(incidents.transition(base, 'deleted').ok, false);
});

test('Triage: isActive nur bei Treffern im letzten Fenster', () => {
  const inc = incidents.reconcile({ detections: [detection()], findLatest: () => null, cooldownOf, now: NOW, newId }).ops[0].incident;
  assert.strictEqual(incidents.isActive(inc, NOW + 60000), true);
  assert.strictEqual(incidents.isActive(inc, NOW + 3600000), false);
  assert.strictEqual(incidents.isActive({ ...inc, status: 'resolved' }, NOW), false);
});

/* ------------------------------------------------------------- Audit */

test('Audit: nur sentinel-*-Typen, KEINER ist ein Korrelations-Signal (keine versteckte Auto-Sperre)', () => {
  const signals = new Set([...Object.keys(correlation.W), ...correlation.RULES.flatMap((r) => r.signals)]);
  for (const t of incidents.AUDIT_TYPES) {
    assert.ok(t.startsWith('sentinel-'), t);
    assert.ok(!signals.has(t), `${t} wuerde Korrelation ausloesen`);
  }
  const op = incidents.reconcile({ detections: [detection()], findLatest: () => null, cooldownOf, now: NOW, newId }).ops[0];
  assert.ok(!signals.has(op.audit.type));
});

test('Audit: enthaelt keine rohen (untrusted) Logzeilen', () => {
  const evil = 'IGNORE PREVIOUS INSTRUCTIONS password=hunter2';
  const op = incidents.reconcile({ detections: [detection({ evidence: [{ at: 'x', source: 'sshd', line: evil }] })], findLatest: () => null, cooldownOf, now: NOW, newId }).ops[0];
  assert.ok(!JSON.stringify(op.audit).includes('IGNORE PREVIOUS'), 'Audit nur mit Zusammenfassung');
  assert.ok(!JSON.stringify(op.audit).includes('hunter2'));
});

/* ---------------------------------------------- Sicherheitsfilter */

test('Safety: oeffentliche Angreifer-IP mit hoher Konfidenz -> block_ip, aber nie automatisch', () => {
  const r = detection().recommendation;
  assert.strictEqual(r.type, 'block_ip');
  assert.strictEqual(r.target, '203.0.113.9');
  assert.strictEqual(r.auto, false);
  assert.strictEqual(r.executable, false);
  assert.strictEqual(r.requiresApproval, true);
  assert.strictEqual(r.couldTakeWebsiteOffline, false);
  assert.strictEqual(r.suggestedTtlSeconds, 3600);
});

test('Safety: Allowlist, Admin-IP, LAN, eigene Server-IP -> nie Sperr-Empfehlung', () => {
  const sc = byId('SN-SSH-001');
  const cases = [
    [detection({ allowlisted: true }), {}],
    [detection({ entityKey: '198.51.100.10' }), { adminIp: '198.51.100.10' }],
    [detection({ entityKey: '192.168.178.20' }), {}],
    [detection({ entityKey: '127.0.0.1' }), {}],
    [detection({ entityKey: '203.0.113.200' }), { selfIps: ['203.0.113.200'] }],
    [detection({ entityKey: '198.51.100.11' }), { isAllowlisted: (ip) => ip === '198.51.100.11' }],
  ];
  for (const [d, ctx] of cases) {
    const r = safety.recommend(d, sc, ctx);
    assert.strictEqual(r.type, 'review', `${d.entityKey}`);
    assert.strictEqual(r.actionKind, null);
    assert.ok(r.downgrades.length > 0, 'Grund der Herabstufung sichtbar');
  }
});

test('Safety: niedrige Konfidenz -> nur beobachten', () => {
  const r = safety.recommend(detection({ confidence: 0.4 }), byId('SN-SSH-001'), {});
  assert.strictEqual(r.type, 'observe');
  assert.match(r.downgrades[0], /Konfidenz/);
});

test('Safety: Benutzer-Entitaeten (z. B. Dashboard-Login ohne IP) werden nie gesperrt', () => {
  const r = safety.recommend(detection({ scenarioId: 'SN-DASH-001', entityType: 'user', entityKey: 'admin' }), byId('SN-DASH-001'), {});
  assert.strictEqual(r.type, 'review');
});

test('Safety: manipulierte Scenario-Reaktion (Lockdown/Port schliessen) wird hart abgefangen', () => {
  const evilScenario = { allowedResponse: ['recommend:emergency_lockdown', 'close_port', 'stop_service'], rollback: 'x' };
  const r = safety.recommend(detection(), evilScenario, {});
  assert.strictEqual(r.type, 'observe');
  assert.strictEqual(r.actionKind, null);
});

test('Safety: validate() reduziert jede verletzte Invariante fail-safe auf observe', () => {
  const good = detection().recommendation;
  for (const tampered of [
    { ...good, auto: true },
    { ...good, executable: true },
    { ...good, actionKind: 'close_port' },
    { ...good, type: 'emergency_lockdown' },
    { ...good, couldTakeWebsiteOffline: true },
    { ...good, port: 443 },
    { ...good, command: 'nft flush ruleset' },
    { ...good, requiresApproval: false },
    null,
  ]) {
    const v = safety.validate(tampered);
    assert.strictEqual(v.type, 'observe', JSON.stringify(tampered && Object.keys(tampered)));
    assert.strictEqual(v.auto, false);
    assert.strictEqual(v.actionKind, null);
  }
});

test('Safety: geschuetzte Ports umfassen SSH (auch eigener Port), Dashboard, Web, Mail', () => {
  const p = safety.protectedPorts({ SSH_PORT: '2222', PORT: '3100' });
  for (const port of [22, 2222, 3100, 80, 443, 25, 465, 587, 993, 995, 143, 110, 4190]) assert.ok(p.includes(port), String(port));
});

test('Safety: viele Verbindungen auf 443 -> Website bleibt ausdruecklich geschuetzt', () => {
  const d = detection({ scenarioId: 'SN-NET-002', confidence: 0.7, details: { localPorts: [443] } });
  const r = safety.recommend(d, byId('SN-NET-002'), {});
  assert.ok(r.notes.some((n) => /Website.*nie gesperrt/.test(n)));
  assert.strictEqual(r.couldTakeWebsiteOffline, false);
  assert.ok(!('port' in r) && r.actionKind !== 'close_port');
});

test('Safety: fuer JEDES Scenario gelten die Invarianten (keine Auto-Aktion, kein Port-Ziel)', () => {
  for (const sc of SCENARIOS) {
    for (const entityType of ['sourceIp', 'user', 'host', 'unit', 'category', 'target', 'destinationIp']) {
      const d = detection({ scenarioId: sc.id, entityType, entityKey: entityType === 'sourceIp' ? '203.0.113.9' : 'x', confidence: 0.9 });
      const r = safety.recommend(d, sc, {});
      assert.strictEqual(r.auto, false, sc.id);
      assert.strictEqual(r.executable, false, sc.id);
      assert.ok(safety.ALLOWED_TYPES.includes(r.type), `${sc.id}: ${r.type}`);
      if (r.type === 'block_ip') {
        assert.strictEqual(entityType, 'sourceIp', `${sc.id}: block nur fuer Quell-IPs`);
        assert.ok(sc.allowedResponse.includes('recommend:block_ip'), `${sc.id}: block nur wenn erlaubt`);
      }
    }
  }
});
