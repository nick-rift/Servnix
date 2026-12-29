'use strict';

/** Tests fuer den Gesamt-Schutzstatus (agentStatus.compute). Rein & deterministisch. */
const { test } = require('node:test');
const assert = require('node:assert');
const st = require('../server/lib/agentStatus');

const aliveHb = { alive: true, at: new Date().toISOString(), ageSec: 2 };
const deadHb = { alive: false, at: null, ageSec: null };

test('Agent aus -> agent_down, NICHT grün', () => {
  const r = st.compute({ heartbeat: deadHb, incidents: [] });
  assert.equal(r.status, 'agent_down');
  assert.notEqual(r.color, 'green');
});

test('Agent läuft, keine Incidents, Schutz stark -> protected (grün)', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [], protection: { level: 'strong', guardDown: false } });
  assert.equal(r.status, 'protected');
  assert.equal(r.color, 'green');
  assert.equal(r.agentRunning, true);
});

test('aktiver kritischer Incident -> attack (rot)', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [{ status: 'open', severity: 'critical' }], protection: { level: 'strong' } });
  assert.equal(r.status, 'attack');
  assert.equal(r.color, 'red');
  assert.equal(r.seriousIncidents, 1);
});

test('Lockdown aktiv -> emergency (rot), überstimmt alles', () => {
  const r = st.compute({ heartbeat: aliveHb, shieldActive: true, incidents: [] });
  assert.equal(r.status, 'emergency');
  assert.equal(r.color, 'red');
});

test('veraltete Daten -> stale (orange), nicht grün', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [], dataAgeSec: 600, protection: { level: 'strong' } });
  assert.equal(r.status, 'stale');
  assert.notEqual(r.color, 'green');
});

test('Agent läuft aber Schutz unvollständig -> limited (orange)', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [], protection: { level: 'weak', guardDown: false } });
  assert.equal(r.status, 'limited');
  assert.equal(r.color, 'orange');
});

test('fehlender Pflicht-Layer (z.B. Firewall) bleibt limited und wird nicht gruen', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [], protection: { level: 'warn', requiredDown: true, guardDown: false } });
  assert.equal(r.status, 'limited');
  assert.equal(r.color, 'orange');
});

test('resolved/false-positive Incidents zählen NICHT als aktiv', () => {
  const r = st.compute({ heartbeat: aliveHb, incidents: [{ status: 'resolved', severity: 'critical' }, { status: 'false-positive', severity: 'high' }], protection: { level: 'strong' } });
  assert.equal(r.status, 'protected');
  assert.equal(r.activeIncidents, 0);
});
