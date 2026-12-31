'use strict';

/**
 * MFA-Replay-Schutz (RFC 6238, 5.2): ein erfolgreich verwendeter TOTP-Code ist
 * verbraucht – pro Benutzer, in jeder Sitzung, auch nach Neustart. Neue
 * Zeitperiode funktioniert; Recovery-Codes bleiben einmalig und unabhaengig.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-mfa-replay-'));
process.env.SERVNIX_DATA_DIR = DATA;
const identity = require('../server/lib/identity');
const totp = require('../server/lib/totp');

const STEP = 30000;
// Beginn der aktuellen Periode; enrolled() setzt T0 bei jeder Einrichtung neu,
// damit ein Periodenwechsel waehrend des Testlaufs keine Kollision mit dem
// (in Echtzeit geprueften) Bestaetigungscode der Vorperiode erzeugt.
let T0 = Math.floor(Date.now() / STEP) * STEP;
const code = (secret, offset = 0) => totp.totp(secret, { time: T0 + offset * STEP + 1000 });
const at = (offset) => ({ time: T0 + offset * STEP + 1000 });
const children = [];
after(() => { for (const c of children) { try { c.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(DATA, { recursive: true, force: true }); });

let n = 0;
function enrolled(name = `u${++n}`) {
  identity.createUser({ username: name, password: 'Passwort123!', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment(name, { password: 'Passwort123!' });
  // nicht in den letzten 2 s einer Periode einrichten (Wechsel zwischen T0 und Bestaetigung)
  while (Date.now() % STEP > STEP - 2000) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  T0 = Math.floor(Date.now() / STEP) * STEP;
  // Bestaetigung mit dem Code der VORPERIODE, damit die Tests mit der aktuellen Periode beginnen
  const r = identity.confirmMfa(name, totp.totp(secret, { time: T0 - STEP + 1000 }));
  assert.strictEqual(r.ok, true);
  return { name, secret, recovery: r.recoveryCodes };
}

test('matchTotp liefert den Zeitschritt; verifyTotp bleibt kompatibel', () => {
  const s = totp.generateSecret();
  const c = totp.totp(s, { time: T0 + 1000 });
  assert.strictEqual(totp.matchTotp(s, c, { time: T0 + 1000 }), Math.floor((T0 + 1000) / STEP));
  assert.strictEqual(totp.matchTotp(s, c, { time: T0 + STEP + 1000 }), Math.floor((T0 + 1000) / STEP), 'im Toleranzfenster');
  assert.strictEqual(totp.matchTotp(s, '000000x'), null);
  assert.strictEqual(totp.verifyTotp(s, c, { time: T0 + 1000 }), true);
});

test('Gueltiger Code wird akzeptiert, derselbe Code danach nicht erneut (gleiche Periode)', () => {
  const u = enrolled();
  assert.deepStrictEqual(identity.checkMfa(u.name, code(u.secret), at(0)), { ok: true, reason: null, method: 'totp' });
  assert.deepStrictEqual(identity.checkMfa(u.name, code(u.secret), at(0)), { ok: false, reason: 'replay', method: null });
  assert.strictEqual(identity.verifyMfa(u.name, code(u.secret), at(0)), false);
});

test('Aelterer Code aus dem Toleranzfenster wird nach einem neueren ebenfalls abgelehnt', () => {
  const u = enrolled();
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 1), at(1)).ok, true);
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 0), at(1)).reason, 'replay', 'Code der Vorperiode, obwohl noch im Fenster');
});

test('Neue Zeitperiode: der naechste Code funktioniert', () => {
  const u = enrolled();
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 0), at(0)).ok, true);
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 1), at(1)).ok, true);
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 1), at(1)).reason, 'replay');
});

test('Bestaetigungscode der Einrichtung ist verbraucht', () => {
  identity.createUser({ username: 'enroll', password: 'Passwort123!', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment('enroll', { password: 'Passwort123!' });
  const c = totp.totp(secret);
  assert.strictEqual(identity.confirmMfa('enroll', c).ok, true);
  assert.strictEqual(identity.checkMfa('enroll', c).reason, 'replay');
});

test('Recovery-Code: funktioniert nach TOTP-Nutzung, ist einmalig und beeinflusst TOTP nicht', () => {
  const u = enrolled();
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret), at(0)).ok, true);
  assert.deepStrictEqual(identity.checkMfa(u.name, u.recovery[0], at(0)), { ok: true, reason: null, method: 'recovery' });
  assert.strictEqual(identity.checkMfa(u.name, u.recovery[0], at(0)).reason, 'invalid', 'verbraucht');
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 1), at(1)).ok, true, 'naechster TOTP weiterhin gueltig');
  assert.strictEqual(identity.recoveryCodesRemaining(u.name), u.recovery.length - 1);
});

test('Wiederverwendete Codes zaehlen als Fehlversuch und fuehren zur Sperre', () => {
  const u = enrolled();
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret), at(0)).ok, true);
  for (let i = 0; i < identity.MFA_MAX_FAILURES; i++) identity.checkMfa(u.name, code(u.secret), at(0));
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret, 1), at(1)).reason, 'locked');
});

test('MFA abschalten: verbrauchter Code wird abgelehnt', () => {
  const u = enrolled();
  assert.strictEqual(identity.checkMfa(u.name, code(u.secret), at(0)).ok, true);
  assert.strictEqual(identity.disableMfa(u.name, { password: 'Passwort123!', token: code(u.secret) }), false);
  assert.strictEqual(identity.getUser(u.name).mfaEnabled, true);
});

test('Nach Neustart (neuer Prozess) bleibt der Code verbraucht; Zaehler ist nicht oeffentlich', () => {
  const u = enrolled();
  const c = totp.totp(u.secret);
  assert.strictEqual(identity.checkMfa(u.name, c).ok, true);
  const r = execFileSync(process.execPath, ['--no-warnings', '-e', `const i=require(${JSON.stringify(path.join(ROOT, 'server', 'lib', 'identity.js'))}); process.stdout.write(JSON.stringify(i.checkMfa(${JSON.stringify(u.name)}, ${JSON.stringify(c)})));`], { env: { ...process.env, SERVNIX_DATA_DIR: DATA }, encoding: 'utf8' });
  assert.strictEqual(JSON.parse(r).reason, 'replay');
  assert.ok(!('mfaLastCounter' in identity.listUsers().find((x) => x.username === u.name)));
});

test('Re-Auth: Code aus Sitzung A wird in Sitzung B abgelehnt; B braucht einen neuen Code', async () => {
  const u = enrolled('sessionuser');
  const routes = {};
  const app = { get: (p, h) => { routes[`GET ${p}`] = h; }, post: (p, h) => { routes[`POST ${p}`] = h; }, put: () => {}, delete: () => {} };
  require('../server/lib/ai/dashboardApi').mount(app, { authMode: 'session', identity, env: { SERVNIX_DATA_DIR: DATA } });
  const reauth = async (sid, mfa) => {
    let out = {};
    const res = { status(c) { out.code = c; return this; }, json(b) { out.body = b; out.code = out.code || 200; return this; } };
    await routes['POST /api/v1/ai/reauth']({ user: { username: u.name, role: 'admin' }, _svSessionId: sid, body: { password: 'Passwort123!', mfa } }, res);
    return out;
  };
  const now = totp.totp(u.secret);
  assert.strictEqual((await reauth('A', now)).code, 200);
  assert.deepStrictEqual(await reauth('A', now), { code: 401, body: { error: 'mfa-replay' } }, 'gleiche Sitzung');
  assert.deepStrictEqual(await reauth('B', now), { code: 401, body: { error: 'mfa-replay' } }, 'andere Sitzung');
  assert.strictEqual((await reauth('B', totp.totp(u.secret, { time: Date.now() + STEP }))).code, 200, 'naechster Code (im Fenster)');
  assert.strictEqual((await reauth('C', u.recovery[1])).code, 200, 'Recovery-Code');
});

test('Login am echten Server: zweiter Login mit demselben Code wird abgelehnt und als mfa-replay protokolliert', async () => {
  const u = enrolled('loginuser');
  const port = 46500 + (process.pid % 400);
  const child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', SERVNIX_DATA_DIR: DATA, AUTH_MODE: 'session', RATE_LIMIT_MAX_REQUESTS: '100000', DASHBOARD_MAX_LOGIN_FAILURES: '100000' },
    stdio: ['ignore', 'ignore', 'ignore'],
  });
  children.push(child);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) { try { await fetch(base + '/api/health'); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const login = (mfa) => fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base }, body: JSON.stringify({ username: u.name, password: 'Passwort123!', mfa }) });
  const c = totp.totp(u.secret);
  assert.strictEqual((await login(c)).status, 200);
  const second = await login(c);
  assert.strictEqual(second.status, 401);
  assert.strictEqual((await second.json()).reason, 'mfa-replay');
  const db = require('../server/lib/db');
  const row = db.get().listAuthFailures({ limit: 5 }).find((r) => r.user === u.name);
  assert.strictEqual(row.reason, 'mfa-replay');
  assert.ok(!JSON.stringify(db.get()._raw.prepare('SELECT * FROM auth_failures').all()).includes(c), 'Code nie gespeichert');
  assert.strictEqual((await login(u.recovery[2])).status, 200, 'Recovery-Code weiterhin nutzbar');
});
