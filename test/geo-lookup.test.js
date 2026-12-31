'use strict';

/** Geo-IP: Standard aus, nur HTTPS ueber den gehaerteten Client, strenge URL-Pruefung. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const geo = require('../server/lib/geoLookup');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-geo-'));
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });
beforeEach(() => geo._clearCache());

function spy(body = { success: true, country: 'Niederlande', country_code: 'NL', city: 'Amsterdam', connection: { org: 'Beispiel-ISP' }, latitude: 52.37, longitude: 4.9 }) {
  const calls = [];
  const request = async (o) => { calls.push(o); return { status: 200, body: JSON.stringify(body) }; };
  return { calls, request };
}

test('Standard: aus – keine Anfrage, keine Daten, nichts uebertragen', async () => {
  const s = spy();
  assert.deepStrictEqual(await geo.lookup(['198.51.100.7', '203.0.113.9'], { env: {}, request: s.request }), {});
  assert.strictEqual(s.calls.length, 0);
  assert.deepStrictEqual(geo.status({}), { enabled: false, active: false, provider: 'ipwho.is', valid: true, reason: null, transfersIpsTo: null });
  assert.strictEqual(geo.enabled({ GEO_LOOKUP: 'TRUE ' }), true);
  for (const v of ['', '1', 'yes', 'false', 'on']) assert.strictEqual(geo.enabled({ GEO_LOOKUP: v }), false, `GEO_LOOKUP=${v}`);
});

test('Aktiv: nur HTTPS ueber den gehaerteten Client (kind cloud), private IPs nie gesendet, Cache', async () => {
  const s = spy(); const env = { GEO_LOOKUP: 'true' };
  const r = await geo.lookup(['198.51.100.7', '192.168.1.5', '10.0.0.1', '127.0.0.1', 'kein-ip', '198.51.100.7/../x'], { env, request: s.request });
  assert.strictEqual(s.calls.length, 1, 'nur die eine oeffentliche, gueltige IP');
  assert.strictEqual(s.calls[0].url, 'https://ipwho.is/198.51.100.7');
  assert.strictEqual(s.calls[0].kind, 'cloud', 'gehaerteter Client: HTTPS, oeffentliches Ziel, TLS-Pruefung, keine Redirects');
  assert.strictEqual(s.calls[0].method, 'GET');
  assert.deepStrictEqual(r['198.51.100.7'], { country: 'Niederlande', countryCode: 'NL', city: 'Amsterdam', org: 'Beispiel-ISP', lat: 52.37, lon: 4.9 });
  assert.strictEqual(r['192.168.1.5'].country, 'Privat/LAN');
  assert.ok(!('kein-ip' in r));
  await geo.lookup(['198.51.100.7'], { env, request: s.request });
  assert.strictEqual(s.calls.length, 1, 'zweiter Aufruf aus dem Cache');
  assert.strictEqual(geo.status(env).transfersIpsTo, 'ipwho.is');
});

test('Unsichere oder unzulaessige URL: eingeschaltet, aber keine einzige Anfrage', async () => {
  for (const url of ['http://ip-api.com/json/{ip}', 'https://1.2.3.4/{ip}', 'https://localhost/{ip}', 'https://u:p@geo.example.com/{ip}', 'https://geo.example.com:8443/{ip}', 'https://geo.example.com/json', 'ftp://geo.example.com/{ip}']) {
    const s = spy(); const env = { GEO_LOOKUP: 'true', GEO_LOOKUP_URL: url };
    assert.deepStrictEqual(await geo.lookup(['198.51.100.7'], { env, request: s.request }), {}, url);
    assert.strictEqual(s.calls.length, 0, url);
    const st = geo.status(env);
    assert.deepStrictEqual([st.enabled, st.active, st.transfersIpsTo], [true, false, null], url);
    assert.ok(st.reason, url);
  }
  assert.strictEqual(geo.status({ GEO_LOOKUP: 'true', GEO_LOOKUP_URL: 'http://ip-api.com/json/{ip}' }).reason, 'https-required');
});

test('Eigene HTTPS-URL mit Query, Antwortformate, Fehlerantworten, Begrenzung je Aufruf', async () => {
  const env = { GEO_LOOKUP: 'true', GEO_LOOKUP_URL: 'https://geo.example.com/lookup?ip={ip}&fields=basic' };
  const s = spy({ status: 'success', country: 'Deutschland', countryCode: 'DE', city: 'Berlin', org: 'X', lat: 52.5, lon: 13.4 });
  const r = await geo.lookup(['198.51.100.8'], { env, request: s.request });
  assert.strictEqual(s.calls[0].url, 'https://geo.example.com/lookup?ip=198.51.100.8&fields=basic');
  assert.strictEqual(r['198.51.100.8'].countryCode, 'DE');
  assert.deepStrictEqual(geo.normalize({ country_name: 'Frankreich', country_code: 'FR', org: 'Y', latitude: 1, longitude: 2 }).country, 'Frankreich');
  assert.strictEqual(geo.normalize({ success: false, message: 'reserved range' }), null);
  assert.strictEqual(geo.normalize({ status: 'fail' }), null);
  const fail = spy({ success: false });
  assert.strictEqual((await geo.lookup(['198.51.100.9'], { env: { GEO_LOOKUP: 'true' }, request: fail.request }))['198.51.100.9'].country, null);
  const many = spy(); const ips = Array.from({ length: 50 }, (_, i) => `198.51.100.${i + 10}`);
  await geo.lookup(ips, { env: { GEO_LOOKUP: 'true' }, request: many.request });
  assert.strictEqual(many.calls.length, geo.MAX_NEW_PER_CALL);
  const err = { calls: 0, request: async () => { err.calls++; throw new Error('ssrf-blocked'); } };
  assert.deepStrictEqual(await geo.lookup(['198.51.100.200'], { env: { GEO_LOOKUP: 'true' }, request: err.request }), {}, 'Fehler des Clients: keine Daten, kein Absturz');
});

test('Kein Codepfad mehr zu ip-api.com ueber HTTP; sshLive nutzt nur das Geo-Modul', () => {
  const live = fs.readFileSync(path.join(ROOT, 'server/lib/sshLive.js'), 'utf8');
  assert.ok(!/require\('https?'\)/.test(live), 'sshLive ohne eigenen HTTP-Client');
  for (const f of ['server/lib/sshLive.js', 'server/lib/geoLookup.js', 'server/index.js']) assert.ok(!fs.readFileSync(path.join(ROOT, f), 'utf8').includes('ip-api.com'), f);
  const ex = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
  assert.match(ex, /^GEO_LOOKUP=false$/m);
});

test('API: /api/v1/geo/status ehrlich, Standard aus', async () => {
  const port = 33500 + (process.pid % 50); const base = `http://127.0.0.1:${port}`;
  const env = { ...process.env, PORT: String(port), HOST: '127.0.0.1', AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', SERVNIX_DATA_DIR: path.join(TMP, 'd'), SERVNIX_ENV_FILES: path.join(TMP, 'none.env') };
  delete env.GEO_LOOKUP; delete env.GEO_LOOKUP_URL;
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore', env }); procs.push(c);
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const s = await (await fetch(`${base}/api/v1/geo/status`)).json();
  assert.deepStrictEqual([s.enabled, s.active, s.transfersIpsTo], [false, false, null]);
  assert.deepStrictEqual(await (await fetch(`${base}/api/ssh/geo?ips=198.51.100.7`)).json(), {}, 'ohne Opt-in keine Geo-Daten');
});
