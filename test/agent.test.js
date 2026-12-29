'use strict';

/**
 * Tests zur Produktions-/Agent-Struktur: der Schutz haengt nicht am Dashboard,
 * und veraltete/fehlende Heartbeats werden ehrlich als "ausgefallen" erkannt
 * (keine gruene Anzeige bei unbekannten/alten Daten).
 */

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');

const agent = require('../server/agent');
const guard = require('../server/guard');
const heartbeat = require('../server/lib/guardHeartbeat');

test('Agent ist ein eigenes Modul mit Hintergrund-Logik (unabhaengig vom Dashboard)', () => {
  assert.equal(typeof agent.main, 'function');
  assert.equal(typeof agent.startBackgroundJobs, 'function');
  // Der Agent bindet den Guard ein (Guard-Loop laeuft im Agenten).
  assert.equal(typeof guard.main, 'function');
  assert.equal(typeof guard.runOnce, 'function');
});

test('frischer Heartbeat -> Agent gilt als aktiv', () => {
  heartbeat.beat(30);
  const r = heartbeat.read();
  assert.equal(r.alive, true);
  assert.ok(r.ageSec <= 2);
});

test('veralteter Heartbeat -> NICHT aktiv (keine gruene Anzeige bei alten Daten)', () => {
  // Heartbeat mit altem Zeitstempel schreiben (simuliert gestoppten Agenten).
  const old = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  fs.writeFileSync(heartbeat.HEARTBEAT_FILE, JSON.stringify({ at: old, pid: 1, intervalSeconds: 30 }));
  const r = heartbeat.read();
  assert.equal(r.alive, false, 'alter Heartbeat gilt nicht als aktiv');
  assert.ok(r.ageSec >= 150);
});

test('fehlender Heartbeat -> NICHT aktiv (unbekannt ist nicht gruen)', () => {
  try { fs.unlinkSync(heartbeat.HEARTBEAT_FILE); } catch { /* egal */ }
  const r = heartbeat.read();
  assert.equal(r.alive, false);
  assert.equal(r.at, null);
});
