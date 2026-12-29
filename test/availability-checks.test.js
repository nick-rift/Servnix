'use strict';

const test = require('node:test');
const assert = require('node:assert');
const ac = require('../server/lib/availabilityChecks');
const S = ac.STATUS;

// --- HTTP-Klassifizierung ---

test('http: erreichbar (200, schnell) -> ok; langsam -> warning', () => {
  assert.strictEqual(ac.classifyHttp({ httpStatus: 200, responseMs: 100 }), S.OK);
  assert.strictEqual(ac.classifyHttp({ httpStatus: 200, responseMs: 5000, slowMs: 2000 }), S.WARNING);
});

test('http: falscher Status 500 -> critical, 404 -> warning, Fehler -> critical', () => {
  assert.strictEqual(ac.classifyHttp({ httpStatus: 500, responseMs: 10 }), S.CRITICAL);
  assert.strictEqual(ac.classifyHttp({ httpStatus: 404, responseMs: 10 }), S.WARNING);
  assert.strictEqual(ac.classifyHttp({ error: 'conn refused' }), S.CRITICAL);
});

test('checkHttp: Webseite erreichbar', async () => {
  const fetchImpl = async () => ({ status: 200 });
  const r = await ac.checkHttp('https://example.test/health', { fetchImpl });
  assert.strictEqual(r.status, S.OK);
  assert.strictEqual(r.detail.httpStatus, 200);
});

test('checkHttp: Webseite nicht erreichbar (Verbindungsfehler)', async () => {
  const fetchImpl = async () => { throw new Error('ECONNREFUSED'); };
  const r = await ac.checkHttp('https://example.test', { fetchImpl });
  assert.strictEqual(r.status, S.CRITICAL);
  assert.match(r.error, /ECONNREFUSED/);
});

test('checkHttp: Timeout', async () => {
  const fetchImpl = (url, { signal }) => new Promise((_, rej) => {
    signal.addEventListener('abort', () => { const e = new Error('aborted'); e.name = 'AbortError'; rej(e); });
  });
  const r = await ac.checkHttp('https://slow.test', { fetchImpl, timeoutMs: 20 });
  assert.strictEqual(r.status, S.CRITICAL);
  assert.strictEqual(r.error, 'Timeout');
});

test('checkHttp: ohne URL -> not_configured (nie grün)', async () => {
  const r = await ac.checkHttp('', {});
  assert.strictEqual(r.status, S.NOT_CONFIGURED);
});

test('checkHttp: URL-Query wird nicht geloggt (keine Secrets)', async () => {
  const fetchImpl = async () => ({ status: 200 });
  const r = await ac.checkHttp('https://x.test/p?token=SECRET', { fetchImpl });
  assert.ok(!JSON.stringify(r).includes('SECRET'));
});

// --- TLS ---

test('tls: gültig -> ok; bald ablaufend -> warning; abgelaufen/Fehler -> critical', () => {
  assert.strictEqual(ac.classifyTls({ valid: true, daysLeft: 90 }), S.OK);
  assert.strictEqual(ac.classifyTls({ valid: true, daysLeft: 5 }), S.WARNING);
  assert.strictEqual(ac.classifyTls({ valid: true, daysLeft: 0 }), S.CRITICAL);
  assert.strictEqual(ac.classifyTls({ valid: false }), S.CRITICAL);
  assert.strictEqual(ac.classifyTls({ error: 'handshake' }), S.CRITICAL);
});

test('checkTls: TLS-Fehler -> critical', async () => {
  const tlsImpl = async () => { throw new Error('cert expired'); };
  const r = await ac.checkTls('example.test', 443, { tlsImpl });
  assert.strictEqual(r.status, S.CRITICAL);
});

// --- systemd ---

test('checkSystemd: aktiv -> ok, ausgefallen -> critical, keine Berechtigung -> unavailable', async () => {
  const active = await ac.checkSystemd('nginx', { runImpl: async () => ({ ok: true, stdout: 'active' }) });
  assert.strictEqual(active.status, S.OK);
  const dead = await ac.checkSystemd('nginx', { runImpl: async () => ({ ok: false, stdout: 'failed' }) });
  assert.strictEqual(dead.status, S.CRITICAL);
  const denied = await ac.checkSystemd('nginx', { runImpl: async () => ({ ok: false, permissionDenied: true, error: 'permission denied' }) });
  assert.strictEqual(denied.status, S.UNAVAILABLE);
  assert.match(denied.error, /Berechtigung/);
});

// --- Ressourcen ---

test('resources: hohe CPU/RAM -> warning/critical, voller Datenträger -> critical', () => {
  assert.strictEqual(ac.classifyResources({ cpuPct: 50 }).status, S.OK);
  assert.strictEqual(ac.classifyResources({ cpuPct: 85 }).status, S.WARNING);
  assert.strictEqual(ac.classifyResources({ ramPct: 97 }).status, S.CRITICAL);
  assert.strictEqual(ac.classifyResources({ diskPct: 96 }).status, S.CRITICAL);  // voller Datentraeger
  assert.strictEqual(ac.classifyResources({ synRecv: 3000 }).status, S.CRITICAL);
});

test('checkResources: ohne Leser -> unavailable (keine falschen Daten)', async () => {
  const r = await ac.checkResources({});
  assert.strictEqual(r.status, S.UNAVAILABLE);
});

// --- Datenbank ---

test('checkDatabase: Timeout -> critical; ohne DB -> not_configured', async () => {
  const slow = await ac.checkDatabase({ pingImpl: () => new Promise(() => {}), timeoutMs: 20 });
  assert.strictEqual(slow.status, S.CRITICAL);
  const none = await ac.checkDatabase({});
  assert.strictEqual(none.status, S.NOT_CONFIGURED);
});

// --- Agent-Heartbeat ---

test('agent: veralteter Heartbeat -> stale und NIE aktiv', () => {
  const fresh = ac.classifyAgent({ lastHeartbeat: new Date().toISOString(), intervalSec: 30 });
  assert.strictEqual(fresh.status, S.OK);
  assert.strictEqual(fresh.active, true);
  const old = ac.classifyAgent({ lastHeartbeat: new Date(Date.now() - 5 * 60 * 1000).toISOString(), intervalSec: 30 });
  assert.strictEqual(old.status, S.STALE);
  assert.strictEqual(old.active, false);        // stale -> nie aktiv
  const missing = ac.classifyAgent({ intervalSec: 30 });
  assert.strictEqual(missing.status, S.UNAVAILABLE);
  assert.strictEqual(missing.active, false);
});

// --- Externe Prüfung & Aggregation (lokal allein nie "erreichbar") ---

test('external-probe: ohne Endpunkt -> not_configured (nie grün)', async () => {
  const r = await ac.checkExternalProbe('', {});
  assert.strictEqual(r.status, S.NOT_CONFIGURED);
  assert.match(r.detail.detail || r.detail, /nicht eingerichtet/);
});

test('aggregateWebsite: lokal OK aber keine externe Prüfung -> NICHT grün/erreichbar', () => {
  const agg = ac.aggregateWebsite({ local: { status: S.OK }, external: { status: S.NOT_CONFIGURED } });
  assert.strictEqual(agg.reachable, null);          // nicht true
  assert.strictEqual(agg.status, S.NOT_CONFIGURED);
  assert.match(agg.label, /nicht eingerichtet/);
});

test('aggregateWebsite: extern bestätigt -> reachable true', () => {
  const agg = ac.aggregateWebsite({ local: { status: S.OK }, external: { status: S.OK } });
  assert.strictEqual(agg.reachable, true);
});

test('aggregateWebsite: extern kritisch -> reachable false', () => {
  const agg = ac.aggregateWebsite({ local: { status: S.OK }, external: { status: S.CRITICAL } });
  assert.strictEqual(agg.reachable, false);
  assert.strictEqual(agg.status, S.CRITICAL);
});

test('worstStatus: kritisch schlägt alles', () => {
  assert.strictEqual(ac.worstStatus([S.OK, S.WARNING, S.CRITICAL]), S.CRITICAL);
  assert.strictEqual(ac.worstStatus([S.OK, S.OK]), S.OK);
  assert.strictEqual(ac.worstStatus([S.OK, S.STALE]), S.STALE);
});
