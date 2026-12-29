'use strict';

/**
 * Unit-Tests fuer das Servnix-Fundament (node:test, keine externen Abhaengigkeiten).
 * Laufen mit:  node --test
 */

const { test } = require('node:test');
const assert = require('node:assert');

// Tests in ein eigenes Datenverzeichnis lenken? db nutzt server/data - fuer die
// reinen Logik-Tests unten ist kein DB-Zugriff noetig.

const allowlist = require('../server/lib/allowlist');
const mode = require('../server/lib/protectionMode');
const events = require('../server/lib/events');
const baseline = require('../server/lib/baseline');

test('allowlist: exakte IP', () => {
  process.env.GUARD_ALLOWLIST = '203.0.113.5';
  assert.equal(allowlist.isAllowlisted('203.0.113.5'), true);
  assert.equal(allowlist.isAllowlisted('203.0.113.6'), false);
});

test('allowlist: CIDR', () => {
  process.env.GUARD_ALLOWLIST = '10.0.0.0/8';
  assert.equal(allowlist.isAllowlisted('10.5.6.7'), true);
  assert.equal(allowlist.isAllowlisted('11.0.0.1'), false);
});

test('allowlist: IPv6-CIDR und komprimierte Schreibweise', () => {
  process.env.GUARD_ALLOWLIST = '2001:db8:abcd::/48';
  assert.equal(allowlist.isAllowlisted('2001:db8:abcd:12::5'), true);
  assert.equal(allowlist.isAllowlisted('2001:db8:abce::5'), false);

  process.env.GUARD_ALLOWLIST = '2001:0db8::1';
  assert.equal(allowlist.isAllowlisted('2001:db8:0:0:0:0:0:1'), true);
});

test('allowlist: IP-Praefix', () => {
  process.env.GUARD_ALLOWLIST = '203.0.113.';
  assert.equal(allowlist.isAllowlisted('203.0.113.250'), true);
  assert.equal(allowlist.isAllowlisted('203.0.114.1'), false);
});

test('allowlist: Praefix -> nft-CIDR', () => {
  assert.equal(allowlist.toNftAddr('203.0.113.'), '203.0.113.0/24');
  assert.equal(allowlist.toNftAddr('10.'), '10.0.0.0/8');
  assert.equal(allowlist.toNftAddr('198.51.100.42'), '198.51.100.42');
});

test('protection mode: monitor/recommend blockieren keine Auto-Aktionen', () => {
  assert.equal(mode.shouldAutoApply('safe', 'monitor'), false);
  assert.equal(mode.shouldAutoApply('safe', 'recommend'), false);
});

test('protection mode: safe_auto nur sichere Aktionen', () => {
  assert.equal(mode.shouldAutoApply('safe', 'safe_auto'), true);
  assert.equal(mode.shouldAutoApply('intrusive', 'safe_auto'), false);
});

test('protection mode: full_auto/emergency alles', () => {
  assert.equal(mode.shouldAutoApply('intrusive', 'full_auto'), true);
  assert.equal(mode.shouldAutoApply('intrusive', 'emergency'), true);
});

test('event model: normalize erfindet keine Werte', () => {
  const e = events.normalize({ source: 'test' });
  assert.equal(e.severity, 'info'); // Default, nicht erfunden
  assert.equal(e.confidence, 0); // fehlende Confidence -> 0, nicht geraten
  assert.ok(e.eventId && e.timestamp && e.serverId);
  assert.deepEqual(e.evidence, []);
});

test('event model: ungueltige severity faellt auf info zurueck', () => {
  assert.equal(events.normalize({ severity: 'ultra' }).severity, 'info');
  assert.equal(events.normalize({ severity: 'critical' }).severity, 'critical');
});

test('event model: confidence wird auf 0..1 begrenzt', () => {
  assert.equal(events.normalize({ confidence: 5 }).confidence, 1);
  assert.equal(events.normalize({ confidence: -1 }).confidence, 0);
  assert.equal(events.normalize({ confidence: 0.7 }).confidence, 0.7);
});

test('event model: hash aendert sich bei Manipulation', () => {
  const a = events.normalize({ source: 'x', severity: 'high' });
  const h1 = events.hashEvent(a);
  const h2 = events.hashEvent({ ...a, severity: 'low' });
  assert.notEqual(h1, h2);
});

test('baseline: keyOf ist stabil und unterscheidend', () => {
  assert.equal(baseline.keyOf('ports', { proto: 'tcp', port: 22 }), 'tcp:22');
  assert.equal(baseline.keyOf('containers', { engine: 'docker', name: 'web' }), 'docker/web');
  assert.notEqual(
    baseline.keyOf('sshKeys', { user: 'root', fp: 'aaa' }),
    baseline.keyOf('sshKeys', { user: 'root', fp: 'bbb' })
  );
});
