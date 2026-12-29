'use strict';

const test = require('node:test');
const assert = require('node:assert');
const q = require('../server/lib/fwCommandQueue');

// --- Whitelist/Validierung (fail-closed) ---

test('validate: nur fest zugelassene Kommandos', () => {
  assert.strictEqual(q.validate('install').ok, true);
  assert.strictEqual(q.validate('status').ok, true);
  assert.strictEqual(q.validate('rm -rf /').ok, false);
  assert.strictEqual(q.validate('lockdown').ok, false); // bewusst NICHT delegierbar
});

test('validate: Port-Kommandos erfordern gültige Portnummer', () => {
  assert.deepStrictEqual(q.validate('allow-port', 8080).args, ['8080']);
  assert.strictEqual(q.validate('allow-port', 'abc').ok, false);
  assert.strictEqual(q.validate('allow-port', 0).ok, false);
  assert.strictEqual(q.validate('allow-port', 70000).ok, false);
  assert.strictEqual(q.validate('block-port', '').ok, false);
});

// --- Warteschlange: enqueue -> pending -> complete -> get ---

test('enqueue/pending/complete/get: voller Lebenszyklus', () => {
  const id = q.enqueue('allow-port', 8443);
  const pend = q.pending().find((c) => c.id === id);
  assert.ok(pend, 'Kommando ist pending');
  assert.strictEqual(pend.action, 'allow-port');
  assert.deepStrictEqual(pend.args, ['8443']);
  q.complete(id, { ok: true, stdout: 'Port 8443 erlaubt' });
  const done = q.get(id);
  assert.strictEqual(done.status, 'done');
  assert.strictEqual(done.result.ok, true);
  // nach complete nicht mehr pending
  assert.ok(!q.pending().some((c) => c.id === id));
});

test('enqueue: unerlaubtes Kommando wirft (kein Eintrag)', () => {
  assert.throws(() => q.enqueue('reboot'));
  assert.throws(() => q.enqueue('allow-port', 'xyz'));
});

test('complete: unbekannte ID -> false', () => {
  assert.strictEqual(q.complete('gibtsnicht', { ok: true }), false);
});
