'use strict';

/**
 * Etappe 8 – Dashboard-Zugriff im Heimnetz: Bind-Adresse, Port, erlaubte Netze,
 * oeffentlicher Zugriff, Startverweigerung ohne Anmeldung, Warnung bei 0.0.0.0.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');
const access = require('../server/lib/dashboardAccess');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-access-'));
const BASEPORT = 32100 + (process.pid % 60) * 6;
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(DATA, { recursive: true, force: true }); });

function start(env, { wait = true } = {}) {
  const out = [];
  const env0 = { ...process.env };
  for (const k of Object.keys(env0)) if (/^(DASHBOARD_|HOST$|PORT$|TRUSTED_PROXIES|AUTH_MODE)/.test(k)) delete env0[k];
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...env0, SERVNIX_DATA_DIR: path.join(DATA, String(procs.length)), SERVNIX_ENV_FILES: path.join(DATA, 'none.env'), RATE_LIMIT_MAX_REQUESTS: '100000', ...env } });
  c.stdout.on('data', (d) => out.push(String(d))); c.stderr.on('data', (d) => out.push(String(d)));
  procs.push(c);
  const exited = new Promise((r) => c.on('exit', (code) => r(code)));
  return { c, out, exited };
}
async function up(base) { for (let i = 0; i < 150; i++) { try { await fetch(base + '/api/health'); return true; } catch { await new Promise((r) => setTimeout(r, 100)); } } return false; }
const via = (base, ip) => fetch(`${base}/api/health`, { headers: { 'X-Forwarded-For': ip } }).then((r) => r.status);

test('Konfiguration: sichere Standards, Vorrang DASHBOARD_* vor HOST/PORT, Fehler bei ungueltigen Werten', () => {
  const d = access.resolveConfig({});
  assert.deepStrictEqual([d.bind, d.port, d.publicAccess, d.loopbackOnly, d.allowedExplicit, d.errors], ['127.0.0.1', 3000, false, true, false, []]);
  assert.deepStrictEqual(d.allowed, access.DEFAULT_PRIVATE);
  assert.deepStrictEqual([access.resolveConfig({ HOST: '10.0.0.2', PORT: '4000' }).bind, access.resolveConfig({ HOST: '10.0.0.2', PORT: '4000' }).port], ['10.0.0.2', 4000]);
  const o = access.resolveConfig({ HOST: '10.0.0.2', PORT: '4000', DASHBOARD_BIND_ADDRESS: '192.168.1.10', DASHBOARD_PORT: '8443' });
  assert.deepStrictEqual([o.bind, o.port], ['192.168.1.10', 8443]);
  assert.strictEqual(access.resolveConfig({ DASHBOARD_BIND_ADDRESS: 'localhost' }).bind, '127.0.0.1');
  for (const [env, re] of [[{ DASHBOARD_BIND_ADDRESS: 'mein-server' }, /keine IP/], [{ DASHBOARD_PORT: '70000' }, /Port/], [{ DASHBOARD_PORT: 'abc' }, /Port/],
    [{ DASHBOARD_ALLOWED_NETWORKS: '10.0.0.0/8, kaputt/99' }, /ungueltige/], [{ DASHBOARD_PUBLIC_ACCESS: 'ja' }, /true oder false/]]) {
    assert.match(access.resolveConfig(env).errors.join(' '), re, JSON.stringify(env));
  }
  for (const b of ['0.0.0.0', '::']) assert.ok(access.resolveConfig({ DASHBOARD_BIND_ADDRESS: b }).warnings.includes('Listening on all interfaces can expose the dashboard to the internet.'), b);
  assert.match(access.resolveConfig({ DASHBOARD_BIND_ADDRESS: '203.0.113.7' }).warnings.join(' '), /oeffentliche Adresse/);
});

test('Zugriffspruefung: Loopback immer, private Netze standardmaessig, Internet nur mit DASHBOARD_PUBLIC_ACCESS=true', () => {
  const d = access.resolveConfig({});
  const ok = (ip, cfg = d) => access.check(ip, cfg).allowed;
  for (const ip of ['127.0.0.1', '::1', '192.168.1.20', '10.8.0.5', '172.20.1.1', '100.101.102.103', 'fd00::5']) assert.ok(ok(ip), ip);
  for (const ip of ['203.0.113.5', '8.8.8.8', '2001:db8::1']) assert.strictEqual(access.check(ip, d).reason, 'public-access-disabled', ip);
  const pub = access.resolveConfig({ DASHBOARD_PUBLIC_ACCESS: 'true' });
  assert.ok(ok('203.0.113.5', pub) && ok('192.168.1.20', pub));
  const lan = access.resolveConfig({ DASHBOARD_ALLOWED_NETWORKS: '10.0.0.0/8' });
  assert.ok(ok('10.1.2.3', lan) && ok('127.0.0.1', lan));
  assert.strictEqual(access.check('192.168.1.20', lan).reason, 'network-not-allowed');
  const mixed = access.resolveConfig({ DASHBOARD_ALLOWED_NETWORKS: '203.0.113.0/24' });
  assert.strictEqual(access.check('203.0.113.5', mixed).allowed, false, 'oeffentlich trotz Liste nur mit PUBLIC_ACCESS');
  assert.ok(ok('203.0.113.5', access.resolveConfig({ DASHBOARD_ALLOWED_NETWORKS: '203.0.113.0/24', DASHBOARD_PUBLIC_ACCESS: 'true' })));
  assert.strictEqual(access.check('198.51.100.1', access.resolveConfig({ DASHBOARD_ALLOWED_NETWORKS: '203.0.113.0/24', DASHBOARD_PUBLIC_ACCESS: 'true' })).allowed, false);
  assert.strictEqual(access.check(null, d).allowed, false);
});

test('Anmeldung gilt als konfiguriert nur mit AUTH_MODE=session oder Passwort-Hash', () => {
  assert.strictEqual(access.authConfigured({}), false);
  assert.strictEqual(access.authConfigured({ AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: ' ' }), false);
  assert.strictEqual(access.authConfigured({ DASHBOARD_PASSWORD_HASH: 'scrypt$x' }), true);
  assert.strictEqual(access.authConfigured({ AUTH_MODE: 'session' }), true);
});

test('Server: erlaubte und abgewiesene Netze hinter einem vertrauenswuerdigen Proxy', async () => {
  const p1 = BASEPORT; const b1 = `http://127.0.0.1:${p1}`;
  start({ PORT: String(p1), HOST: '127.0.0.1', AUTH_MODE: 'session', TRUSTED_PROXIES: '127.0.0.1' });
  const p2 = BASEPORT + 1; const b2 = `http://127.0.0.1:${p2}`;
  start({ DASHBOARD_PORT: String(p2), DASHBOARD_BIND_ADDRESS: '127.0.0.1', AUTH_MODE: 'session', TRUSTED_PROXIES: '127.0.0.1', DASHBOARD_ALLOWED_NETWORKS: '10.0.0.0/8' });
  assert.ok(await up(b1) && await up(b2));
  assert.strictEqual((await fetch(`${b1}/api/health`)).status, 200, 'Loopback direkt');
  assert.strictEqual(await via(b1, '192.168.1.20'), 200);
  assert.strictEqual(await via(b1, '203.0.113.5'), 403);
  const r = await fetch(`${b1}/login`, { headers: { 'X-Forwarded-For': '203.0.113.5' } });
  assert.strictEqual(r.status, 403); assert.ok(!/10\.0\.0\.0|192\.168/.test(await r.text()), 'keine Konfigurationsdetails');
  assert.strictEqual(await via(b2, '10.1.2.3'), 200);
  assert.strictEqual(await via(b2, '192.168.1.20'), 403);
});

test('Server: Start verweigert ohne Anmeldung auf Netzwerk-Interface und bei ungueltiger Konfiguration', async () => {
  const a = start({ DASHBOARD_BIND_ADDRESS: '0.0.0.0', DASHBOARD_PORT: String(BASEPORT + 2), AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '' });
  assert.strictEqual(await a.exited, 1); assert.match(a.out.join(''), /keine Anmeldung konfiguriert/);
  const b = start({ DASHBOARD_PORT: '99999' });
  assert.strictEqual(await b.exited, 1); assert.match(b.out.join(''), /DASHBOARD_PORT ist kein gueltiger Port/);
  const c = start({ DASHBOARD_BIND_ADDRESS: 'irgendwas', DASHBOARD_PORT: String(BASEPORT + 3) });
  assert.strictEqual(await c.exited, 1);
});

test('Server: 0.0.0.0 mit Anmeldung startet und warnt deutlich', async () => {
  const p = BASEPORT + 4;
  const s = start({ DASHBOARD_BIND_ADDRESS: '0.0.0.0', DASHBOARD_PORT: String(p), AUTH_MODE: 'session' });
  assert.ok(await up(`http://127.0.0.1:${p}`));
  await new Promise((r) => setTimeout(r, 200));
  assert.match(s.out.join(''), /Listening on all interfaces can expose the dashboard to the internet\./);
  assert.match(s.out.join(''), /Erlaubte Netze: .*Internet: abgewiesen/);
  // Anmeldung bleibt aktiv: geschuetzte API ohne Session -> 401
  assert.strictEqual((await fetch(`http://127.0.0.1:${p}/api/v1/decisions`)).status, 401);
});

test('Keine feste Dashboard-IP im Code ausser dem Loopback-Standard', () => {
  for (const f of ['server/index.js', 'server/lib/dashboardAccess.js']) {
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    const ips = (src.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter((ip) => !/^(127\.0\.0\.1|0\.0\.0\.0|127\.0\.0\.0|10\.0\.0\.0|172\.16\.0\.0|192\.168\.0\.0|100\.64\.0\.0)$/.test(ip));
    assert.deepStrictEqual(ips, [], f);
  }
});
