'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const q = require('../server/lib/fwCommandQueue');
const rbac = require('../server/lib/rbac');

function clean() {
  for (const f of [q.QUEUE_FILE, q.QUEUE_FILE + '.lock', q.QUEUE_FILE + '.tmp']) {
    try { fs.unlinkSync(f); } catch { /* egal */ }
  }
}

// --- Validierung / Whitelist (fail-closed) ---

test('nur feste Aktionen erlaubt; freier Shell-Befehl & lockdown abgelehnt', () => {
  for (const a of ['install', 'enable', 'disable', 'status', 'list-ports', 'allow-port', 'block-port']) {
    // Port-Aktionen brauchen ein gültiges Argument
    const ok = q.validate(a, q.PORT_COMMANDS.has(a) ? 443 : undefined).ok;
    assert.strictEqual(ok, true, a);
  }
  assert.strictEqual(q.validate('lockdown').ok, false);            // bleibt außerhalb der Queue
  assert.strictEqual(q.validate('status; rm -rf /').ok, false);     // freier Shell-Befehl
  assert.strictEqual(q.validate('reboot').ok, false);
  assert.strictEqual(q.validate('status', '443').ok, false);        // Nicht-Port-Aktion mit Argument
});

test('IP-Sperren akzeptieren IPv4/IPv6, aber keine freien Werte', () => {
  assert.strictEqual(q.validate('block-ip', '198.51.100.10').ok, true);
  assert.strictEqual(q.validate('unblock-ip', '2001:db8::10').ok, true);
  assert.strictEqual(q.validate('block-ip', 'not-an-ip').ok, false);
  assert.strictEqual(q.validate('block-ip', '198.51.100.10; reboot').ok, false);
});

test('ungültige Portnummer wird abgelehnt (erneut 1–65535)', () => {
  assert.strictEqual(q.validate('allow-port', 0).ok, false);
  assert.strictEqual(q.validate('allow-port', 65536).ok, false);
  assert.strictEqual(q.validate('allow-port', 'abc').ok, false);
  assert.strictEqual(q.validate('block-port', -1).ok, false);
  assert.deepStrictEqual(q.validate('allow-port', 443).args, ['443']);
  assert.deepStrictEqual(q.validate('honeypot-enable', 2222).args, ['2222']);
  assert.strictEqual(q.validate('honeypot-enable', 0).ok, false);
  assert.strictEqual(q.validate('honeypot-enable', 65536).ok, false);
  assert.strictEqual(q.validate('honeypot-disable', undefined).ok, true);
});

// --- Berechtigungen: readonly darf keine schreibende Aktion ---

test('Readonly-Benutzer darf keine Firewall-Aktion anfordern (RBAC fail-closed)', () => {
  assert.strictEqual(rbac.can('readonly', 'POST'), false);
  assert.strictEqual(rbac.can('readonly', 'DELETE'), false);
  assert.strictEqual(rbac.can('admin', 'POST'), true);
});

// --- Lebenszyklus, doppelte Ausführung, gefälschte ID ---

test('enqueue→claim→complete: genau einmal ausführbar (keine Doppelausführung)', () => {
  clean();
  const { id } = q.enqueue('allow-port', 8443);
  const first = q.claim(id);
  assert.ok(first, 'erste Beanspruchung erfolgreich');
  const second = q.claim(id);
  assert.strictEqual(second, null, 'zweite Beanspruchung verweigert');
  assert.strictEqual(q.complete(id, { ok: true }, 'success'), true);
  assert.strictEqual(q.complete(id, { ok: true }, 'success'), false); // nicht erneut abschließbar
  assert.strictEqual(q.get(id).status, 'success');
});

test('gefälschte/unbekannte Request-ID: claim/complete/get schlagen sicher fehl', () => {
  assert.strictEqual(q.claim('gibtsnicht'), null);
  assert.strictEqual(q.complete('gibtsnicht', { ok: true }), false);
  assert.strictEqual(q.get('gibtsnicht'), null);
});

// --- Ablaufzeit / Agent-Ausfall ---

test('abgelaufene Anfrage wird nicht ausgeführt (expired)', () => {
  clean();
  const { id } = q.enqueue('status', undefined, { ttlMs: 1 });
  const later = Date.now() + 1000;
  assert.strictEqual(q.claim(id, { now: later }), null);  // abgelaufen -> nicht beanspruchbar
  assert.strictEqual(q.get(id).status, 'expired');
});

test('Agent-Ausfall: expireStale markiert liegengebliebene Aufträge als expired', () => {
  clean();
  q.enqueue('status', undefined, { ttlMs: 1 });
  q.enqueue('list-ports', undefined, { ttlMs: 1 });
  const n = q.expireStale({ now: Date.now() + 5000 });
  assert.ok(n >= 2);
  assert.strictEqual(q.pending({ now: Date.now() + 5000 }).length, 0);
});

// --- Agent vertraut der Datei nicht: Re-Validierung ---

test('manipulierte Queue-Datei: Agent re-validiert und führt unerlaubtes Kommando NICHT aus', () => {
  clean();
  // Direkt eine manipulierte Datei schreiben (simulierter unberechtigter Schreiber)
  const forged = [{ id: 'forged-1', nonce: 'x', action: 'status; rm -rf /', args: [], status: 'pending', createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60000).toISOString() }];
  fs.writeFileSync(q.QUEUE_FILE, JSON.stringify(forged), { mode: 0o660 });
  const claimed = q.claim('forged-1');
  assert.strictEqual(claimed, null, 'unerlaubte Aktion wird nicht beansprucht/ausgeführt');
  assert.strictEqual(q.get('forged-1').status, 'failed'); // als fehlgeschlagen markiert
});

test('manipulierter Port in der Datei wird bei claim erneut geprüft', () => {
  clean();
  const forged = [{ id: 'forged-2', nonce: 'x', action: 'block-port', args: ['99999'], status: 'pending', createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60000).toISOString() }];
  fs.writeFileSync(q.QUEUE_FILE, JSON.stringify(forged), { mode: 0o660 });
  assert.strictEqual(q.claim('forged-2'), null);
  assert.strictEqual(q.get('forged-2').status, 'failed');
});

// --- Symlink-Schutz ---

test('Symlink statt Queue-Datei: Lesen/Schreiben wird abgebrochen', () => {
  clean();
  fs.symlinkSync('/etc/passwd', q.QUEUE_FILE);
  try {
    assert.throws(() => q.enqueue('status'), /Symlink/);
  } finally {
    try { fs.unlinkSync(q.QUEUE_FILE); } catch { /* egal */ }
  }
});

// --- Dateirechte: keine World-Rechte ---

test('Queue-Datei hat keine World-Rechte (nur Dashboard+Agent)', () => {
  clean();
  q.enqueue('status');
  const st = fs.statSync(q.QUEUE_FILE);
  assert.strictEqual(st.mode & 0o007, 0, 'keine Rechte für „other"');
});

// --- Queue-Überlauf ---

test('Queue-Überlauf: enqueue über MAX_PENDING wirft', () => {
  clean();
  for (let i = 0; i < q.MAX_PENDING; i++) q.enqueue('status', undefined, { ttlMs: 60000 });
  assert.throws(() => q.enqueue('status'), /voll/);
});

// --- Status fehlgeschlagen (Grundlage für Healthcheck-Fehler/Rollback in Phase 3) ---

test('fehlgeschlagene Ausführung -> Status failed', () => {
  clean();
  const { id } = q.enqueue('enable');
  q.claim(id);
  q.complete(id, { ok: false, error: 'Script-Fehler' }, 'failed');
  assert.strictEqual(q.get(id).status, 'failed');
  assert.strictEqual(q.get(id).result.ok, false);
});
