'use strict';

/**
 * Stufe-3-Tests: Incident-Korrelation. Rein & deterministisch durch injizierte
 * In-Memory-Stores - kein echter DB-/Systemzugriff, keine Race-Conditions.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const correlation = require('../server/lib/correlation');
const events = require('../server/lib/events');
const protectionMode = require('../server/lib/protectionMode');

let SEQ = 0;
function ev(type, over = {}) {
  return {
    eventId: `e${++SEQ}`,
    type,
    timestamp: over.timestamp || new Date().toISOString(),
    sourceIp: over.sourceIp || null,
    affectedService: over.affectedService || null,
    affectedProcess: over.affectedProcess || null,
    container: over.container || null,
    evidence: over.evidence || [type],
  };
}

function makeMemDb() {
  const incidents = new Map();
  const api = {
    findOpenIncident(rk, ek) {
      for (const i of [...incidents.values()].reverse()) {
        if (i.ruleKey === rk && i.entityKey === ek && ['open', 'investigating'].includes(i.status)) return i;
      }
      return null;
    },
    upsertIncident(inc) { incidents.set(inc.incidentId, JSON.parse(JSON.stringify(inc))); },
    getIncident(id) { return incidents.get(id) || null; },
    listIncidents() { return [...incidents.values()]; },
    setIncidentStatus(id, s) { const i = incidents.get(id); if (i) i.status = s; },
  };
  return { get: () => api, _map: incidents };
}

function makeFakeActions() {
  const calls = [];
  return {
    calls,
    async apply(kind, params, opts) {
      calls.push({ kind, params, opts });
      // spiegelt die echte Modus-Gate-Logik des Aktions-Frameworks
      if (!opts.manual && !protectionMode.shouldAutoApply('safe')) return { suppressed: true, mode: protectionMode.current() };
      return { ok: true, actionId: 'fake-action' };
    },
  };
}

function makeEvents(list) {
  const recorded = [];
  return { list: () => list, record: (e) => { recorded.push(e); return e; }, recorded };
}

// 1
test('korrekte Korrelation: SSH-Bruteforce + Portscan derselben IP', () => {
  const d = correlation.correlate([ev('ssh-bruteforce', { sourceIp: '1.2.3.4' }), ev('portscan', { sourceIp: '1.2.3.4' })]);
  assert.equal(d.length, 1);
  assert.equal(d[0].ruleKey, 'bruteforce_scan');
  assert.equal(d[0].entityKey, '1.2.3.4');
  assert.equal(d[0].confidence, 0.9); // 0.5 + 0.4 transparent
  assert.equal(d[0].confidenceBreakdown.length, 2);
});

// 2
test('kein Incident bei nur EINEM Einzelereignis (nie Auto-Aktion)', () => {
  const d = correlation.correlate([ev('ssh-bruteforce', { sourceIp: '1.2.3.4' })]);
  assert.equal(d.length, 0);
});

// 3
test('Zeitfenster: Signale ausserhalb des Fensters korrelieren nicht', () => {
  const old = new Date(Date.now() - 2000 * 1000).toISOString(); // weit vor 600s-Fenster
  const d = correlation.correlate([
    ev('ssh-bruteforce', { sourceIp: '9.9.9.9', timestamp: old }),
    ev('portscan', { sourceIp: '9.9.9.9' }),
  ]);
  assert.equal(d.length, 0);
});

// 4
test('False Positive: unterschiedliche IPs werden nicht verknüpft', () => {
  const d = correlation.correlate([
    ev('ssh-bruteforce', { sourceIp: '1.1.1.1' }),
    ev('portscan', { sourceIp: '2.2.2.2' }),
  ]);
  assert.equal(d.length, 0);
});

// 5
test('Deduplizierung: identische Ereignisse zählen nur einmal', () => {
  const dup = { sourceIp: '5.5.5.5', evidence: ['same'] };
  const d = correlation.correlate([
    ev('ssh-bruteforce', dup), ev('ssh-bruteforce', dup), ev('ssh-bruteforce', dup),
    ev('portscan', { sourceIp: '5.5.5.5' }),
  ]);
  assert.equal(d.length, 1);
  assert.equal(d[0].confidence, 0.9); // nicht durch Duplikate aufgebläht
  assert.equal(d[0].eventIds.length, 2);
});

// 6
test('mehrere parallele Incidents: zwei IPs -> zwei Incidents', () => {
  const d = correlation.correlate([
    ev('ssh-bruteforce', { sourceIp: '1.1.1.1' }), ev('portscan', { sourceIp: '1.1.1.1' }),
    ev('ssh-bruteforce', { sourceIp: '2.2.2.2' }), ev('portscan', { sourceIp: '2.2.2.2' }),
  ]);
  assert.equal(d.length, 2);
  assert.deepEqual(new Set(d.map((i) => i.entityKey)), new Set(['1.1.1.1', '2.2.2.2']));
});

// 7
test('unterschiedliche betroffene Dienste: Regel pro Service', () => {
  const d = correlation.correlate([
    ev('new-php-file', { affectedService: 'shopA' }), ev('php-spawned-shell', { affectedService: 'shopA' }),
    ev('new-php-file', { affectedService: 'shopB' }), ev('php-spawned-shell', { affectedService: 'shopB' }),
  ]);
  const shellRule = d.filter((i) => i.ruleKey === 'newphp_shell');
  assert.equal(shellRule.length, 2);
  assert.equal(shellRule[0].severity, 'critical');
});

// 8
test('Konfidenz-Berechnung ist nachvollziehbar dokumentiert', () => {
  const d = correlation.correlate([ev('firewall-tampered'), ev('guard-stopped')]);
  assert.equal(d.length, 1);
  const sum = d[0].confidenceBreakdown.reduce((a, b) => a + b.weight, 0);
  assert.equal(Number(Math.min(1, sum).toFixed(3)), d[0].confidence);
  assert.match(d[0].reasoning, /Konfidenz = /);
});

// 9
test('run(): persistiert Incident + nutzt Action-Framework mit manual:false', async () => {
  const list = [ev('ssh-bruteforce', { sourceIp: '7.7.7.7' }), ev('portscan', { sourceIp: '7.7.7.7' })];
  const db = makeMemDb();
  const fakeActions = makeFakeActions();
  process.env.PROTECTION_MODE = 'full_auto';
  const r = await correlation.run({ lib: { db, events: makeEvents(list), actions: fakeActions, protectionMode } });
  assert.equal(r.incidents, 1);
  assert.equal(db.get().listIncidents().length, 1);
  assert.equal(fakeActions.calls.length, 1);
  assert.equal(fakeActions.calls[0].opts.manual, false, 'nur über das Aktions-Framework, automatisch');
  assert.equal(fakeActions.calls[0].kind, 'block_ip');
  process.env.PROTECTION_MODE = 'safe_auto';
});

// 10
test('run(): Deduplizierung über DB-Neustart (gleicher Incident, kein Duplikat)', async () => {
  const list = [ev('ssh-bruteforce', { sourceIp: '8.8.8.8' }), ev('portscan', { sourceIp: '8.8.8.8' })];
  const db = makeMemDb(); // bleibt bestehen = "Neustart" mit persistenter DB
  const fakeActions = makeFakeActions();
  await correlation.run({ lib: { db, events: makeEvents(list), actions: fakeActions, protectionMode } });
  await correlation.run({ lib: { db, events: makeEvents(list), actions: fakeActions, protectionMode } });
  assert.equal(db.get().listIncidents().length, 1, 'kein Duplikat nach zweitem Lauf');
});

// 11
test('run(): Monitor-Modus führt KEINE Auto-Aktion aus', async () => {
  const list = [ev('ssh-bruteforce', { sourceIp: '3.3.3.3' }), ev('portscan', { sourceIp: '3.3.3.3' })];
  const db = makeMemDb();
  const fakeActions = makeFakeActions();
  process.env.PROTECTION_MODE = 'monitor';
  const r = await correlation.run({ lib: { db, events: makeEvents(list), actions: fakeActions, protectionMode } });
  assert.equal(r.details[0].action.suppressed, true);
  assert.equal(db.get().listIncidents().length, 1, 'Incident wird trotzdem dokumentiert');
  process.env.PROTECTION_MODE = 'safe_auto';
});

// 12
test('run(): Recommend-Modus führt KEINE Auto-Aktion aus', async () => {
  const list = [ev('ssh-bruteforce', { sourceIp: '4.4.4.4' }), ev('portscan', { sourceIp: '4.4.4.4' })];
  const db = makeMemDb();
  const fakeActions = makeFakeActions();
  process.env.PROTECTION_MODE = 'recommend';
  const r = await correlation.run({ lib: { db, events: makeEvents(list), actions: fakeActions, protectionMode } });
  assert.equal(r.details[0].action.suppressed, true);
  process.env.PROTECTION_MODE = 'safe_auto';
});

// 13
test('Incident-Auflösung: Status wird gesetzt (resolved/false-positive)', async () => {
  const list = [ev('new-root-user'), ev('new-ssh-key')];
  const db = makeMemDb();
  await correlation.run({ lib: { db, events: makeEvents(list), actions: makeFakeActions(), protectionMode } });
  const inc = db.get().listIncidents()[0];
  assert.equal(inc.status, 'open');
  db.get().setIncidentStatus(inc.incidentId, 'false-positive');
  assert.equal(db.get().getIncident(inc.incidentId).status, 'false-positive');
});

// 14
test('Hash-Chain: Manipulation eines mittleren Audit-Events wird erkannt', () => {
  const a = events.normalize({ source: 'correlation', type: 'incident-opened', severity: 'high' });
  a.prevHash = null; a.hash = events.hashEvent(a);
  const b = events.normalize({ source: 'correlation', type: 'incident-updated', severity: 'high' });
  b.prevHash = a.hash; b.hash = events.hashEvent(b);
  const c = events.normalize({ source: 'correlation', type: 'incident-opened', severity: 'critical' });
  c.prevHash = b.hash; c.hash = events.hashEvent(c);
  // b nachträglich manipulieren -> c.prevHash passt nicht mehr zum neuen b.hash
  const bTampered = { ...b, severity: 'low' };
  assert.notEqual(events.hashEvent(bTampered), b.hash, 'Hash ändert sich bei Manipulation');
  assert.notEqual(events.hashEvent(bTampered), c.prevHash, 'Kette zu c bricht');
});
