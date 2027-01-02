'use strict';

/** Inaktivitaets-Timeout: endet frueher als die absolute Hoechstdauer, nur echte Aktivitaet verlaengert. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-idle-'));
process.env.SERVNIX_DATA_DIR = path.join(TMP, 'unit');
fs.mkdirSync(process.env.SERVNIX_DATA_DIR, { recursive: true });
const identity = require('../server/lib/identity');
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });

const MIN = 60 * 1000;
const T0 = Date.parse('2026-12-31T10:00:00Z');

test('Konfiguration: Standard 30 Minuten, erlaubt 5–720, sonst Standard', () => {
  assert.strictEqual(identity.idleTimeoutMs({}), 30 * MIN);
  assert.strictEqual(identity.idleTimeoutMs({ SESSION_IDLE_TIMEOUT_MINUTES: '15' }), 15 * MIN);
  for (const v of ['0', '4', '721', '-1', 'abc', '7.5']) assert.strictEqual(identity.idleTimeoutMs({ SESSION_IDLE_TIMEOUT_MINUTES: v }), 30 * MIN, v);
});

test('Ablauf: Inaktivitaet beendet die Session vor der absoluten Hoechstdauer', () => {
  identity.createUser({ username: 'idle1', password: 'IdlePass-12345', role: 'admin' });
  const s = identity.createSession('idle1', { now: T0 });
  const idleMs = 30 * MIN;
  assert.strictEqual(identity.verifySession(s.id, { now: T0 + 29 * MIN, idleMs }).ok, true);
  assert.deepStrictEqual(identity.verifySession(s.id, { now: T0 + 31 * MIN, idleMs }), { ok: false, reason: 'idle' });
  assert.ok(new Date(s.expiresAt).getTime() - T0 >= 11 * 60 * MIN, 'absolute Dauer bleibt 12 h');
});

test('Verlaengerung nur durch Aktivitaet (touch), gedrosselt; Lesen ohne Aktivitaet verlaengert nicht', () => {
  identity.createUser({ username: 'idle2', password: 'IdlePass-12345', role: 'admin' });
  const s = identity.createSession('idle2', { now: T0 });
  const idleMs = 30 * MIN;
  identity.verifySession(s.id, { now: T0 + 20 * MIN, idleMs }); // Hintergrund-Abfrage
  assert.strictEqual(identity.verifySession(s.id, { now: T0 + 31 * MIN, idleMs }).reason, 'idle', 'Lesen ohne touch verlaengert nicht');
  const s2 = identity.createSession('idle2', { now: T0 });
  const v = identity.verifySession(s2.id, { now: T0 + 20 * MIN, idleMs, touch: true });
  assert.strictEqual(v.idleExpiresAt, new Date(T0 + 50 * MIN).toISOString());
  assert.strictEqual(identity.verifySession(s2.id, { now: T0 + 45 * MIN, idleMs }).ok, true);
  assert.strictEqual(identity.verifySession(s2.id, { now: T0 + 51 * MIN, idleMs }).reason, 'idle');
  const s3 = identity.createSession('idle2', { now: T0 });
  identity.verifySession(s3.id, { now: T0 + 10 * 1000, idleMs, touch: true });
  const stored = JSON.parse(fs.readFileSync(path.join(process.env.SERVNIX_DATA_DIR, 'sessions.json'), 'utf8'))[s3.id];
  assert.strictEqual(stored.lastSeenAt, new Date(T0).toISOString(), 'innerhalb von 30 s kein Schreibzugriff');
});

test('Absolute Hoechstdauer gilt auch bei dauernder Aktivitaet', () => {
  identity.createUser({ username: 'idle3', password: 'IdlePass-12345', role: 'admin' });
  const s = identity.createSession('idle3', { now: T0, ttlMs: 60 * MIN });
  const idleMs = 30 * MIN;
  for (let t = 10; t < 60; t += 10) {
    const v = identity.verifySession(s.id, { now: T0 + t * MIN, idleMs, touch: true });
    assert.strictEqual(v.ok, true, `${t} min`);
    assert.ok(Date.parse(v.idleExpiresAt) <= T0 + 60 * MIN, 'nie ueber die Hoechstdauer hinaus');
  }
  assert.strictEqual(identity.verifySession(s.id, { now: T0 + 61 * MIN, idleMs, touch: true }).reason, 'expired');
});

test('Aufraeumen entfernt inaktive Sessions', () => {
  identity.createUser({ username: 'idle4', password: 'IdlePass-12345', role: 'admin' });
  const s = identity.createSession('idle4', { now: T0 });
  identity.sweepSessions({ now: T0 + 40 * MIN, idleMs: 30 * MIN });
  assert.ok(!(s.id in JSON.parse(fs.readFileSync(path.join(process.env.SERVNIX_DATA_DIR, 'sessions.json'), 'utf8'))));
});

test('API: Login, Hintergrund-Abfrage verlaengert nicht, Aktivitaet schon, Inaktivitaet -> 401', async () => {
  const data = path.join(TMP, 'api'); fs.mkdirSync(data);
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(SERVNIX_|DASHBOARD_|AUTH_MODE|SESSION_)/.test(k))),
    SERVNIX_DATA_DIR: data, SERVNIX_ENV_FILES: path.join(TMP, 'none.env'), AUTH_MODE: 'session', SESSION_IDLE_TIMEOUT_MINUTES: '5', SESSION_SECRET: 'x'.repeat(40) };
  execFileSync(process.execPath, ['-e', "require('./server/lib/identity').createUser({username:'admin',password:'ApiIdle-Pass-2026!',role:'admin'})"], { cwd: ROOT, env });
  const port = 33600 + (process.pid % 50); const base = `http://127.0.0.1:${port}`;
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore', env: { ...env, PORT: String(port), HOST: '127.0.0.1' } }); procs.push(c);
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const login = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'ApiIdle-Pass-2026!' }) });
  assert.strictEqual(login.status, 200);
  const setCookies = login.headers.getSetCookie ? login.headers.getSetCookie() : [login.headers.get('set-cookie')];
  const sessionSetCookie = setCookies.find((x) => String(x).startsWith('sv_session='));
  const csrfSetCookie = setCookies.find((x) => String(x).startsWith('sv_csrf='));
  assert.match(sessionSetCookie || '', /SameSite=Lax/i, 'Session-Cookie muss den OAuth-GET-Rueckweg erlauben');
  assert.match(csrfSetCookie || '', /SameSite=Strict/i, 'CSRF-Cookie bleibt strikt');
  const cookie = setCookies.map((x) => x.split(';')[0]).join('; ');
  const me = await (await fetch(`${base}/api/auth/me`, { headers: { cookie } })).json();
  assert.strictEqual(me.idleTimeoutMinutes, 5);
  assert.ok(me.idleExpiresAt && me.expiresAt);
  const file = path.join(data, 'sessions.json');
  const setLastSeen = (msAgo) => { const all = JSON.parse(fs.readFileSync(file, 'utf8')); for (const s of Object.values(all)) s.lastSeenAt = new Date(Date.now() - msAgo).toISOString(); fs.writeFileSync(file, JSON.stringify(all)); };
  const lastSeen = () => Object.values(JSON.parse(fs.readFileSync(file, 'utf8')))[0].lastSeenAt;
  setLastSeen(2 * MIN); const before = lastSeen();
  assert.strictEqual((await fetch(`${base}/api/v1/agent/status`, { headers: { cookie } })).status, 200);
  assert.strictEqual(lastSeen(), before, 'Hintergrund-Abfrage verlaengert nicht');
  assert.strictEqual((await fetch(`${base}/api/v1/agent/status`, { headers: { cookie, 'X-Servnix-Activity': '1' } })).status, 200);
  assert.ok(Date.parse(lastSeen()) > Date.parse(before), 'Aktivitaet verlaengert');
  setLastSeen(6 * MIN);
  assert.strictEqual((await fetch(`${base}/api/v1/agent/status`, { headers: { cookie, 'X-Servnix-Activity': '1' } })).status, 401, 'nach 5 min Inaktivitaet abgemeldet');
});
