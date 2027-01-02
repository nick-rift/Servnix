'use strict';

/**
 * Fehlgeschlagene Dashboard-Logins mit normalisierter Quell-IP:
 *   - Aufbewahrung (Frist + Hoechstzahl) und Grenzwerte
 *   - Whitelist: nie Passwort, MFA-Code, Token oder unbekannter Benutzername
 *   - Migration m006 und Read-only-Modus
 *   - echter Server: Session- und Basic-Modus, MFA, Trusted Proxy vs. gefaelschter
 *     X-Forwarded-For, IPv6, Browser-Challenge zaehlt nicht
 *   - Sentinel SN-DASH-001 gruppiert nach Quell-IP
 *
 * Die Bruteforce-Schwelle ist in den Server-Tests bewusst hoch gesetzt, damit
 * kein Test eine echte Sperre (Blockliste/nftables) ausloest.
 */

const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-authfail-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;
delete process.env.TRUSTED_PROXIES;
delete process.env.AUTH_FAILURE_RETENTION_DAYS;
delete process.env.AUTH_FAILURE_MAX_ROWS;

const db = require('../server/lib/db');
const authFailures = require('../server/lib/authFailures');
const identity = require('../server/lib/identity');
const totp = require('../server/lib/totp');
const { hashPassword } = require('../server/lib/auth');

const NOW = Date.parse('2026-12-31T12:00:00.000Z');
const DAY = 86400000;
const children = [];
after(async () => {
  for (const c of children) { try { c.kill('SIGTERM'); } catch { /* egal */ } }
  await Promise.all(children.map((c) => (c.exitCode !== null || c.signalCode ? null : new Promise((r) => c.once('exit', r)))));
  try { db.get()._raw.close(); } catch { /* egal */ }
  fs.rmSync(DATA, { recursive: true, force: true });
});

const allRows = () => db.get().listAuthFailures({ limit: 10000 });

/* ------------------------------------------------------------------ Aufbewahrung */

test('Aufbewahrung: Standard 30 Tage, Grenzen 1-365; Hoechstzahl Standard 10000, Grenzen 100-100000', () => {
  assert.strictEqual(authFailures.retentionDays({}), 30);
  assert.strictEqual(authFailures.retentionDays({ AUTH_FAILURE_RETENTION_DAYS: '0' }), 1);
  assert.strictEqual(authFailures.retentionDays({ AUTH_FAILURE_RETENTION_DAYS: '9999' }), 365);
  assert.strictEqual(authFailures.retentionDays({ AUTH_FAILURE_RETENTION_DAYS: 'abc' }), 30);
  assert.strictEqual(authFailures.retentionDays({ AUTH_FAILURE_RETENTION_DAYS: '7' }), 7);
  assert.strictEqual(authFailures.maxRows({}), 10000);
  assert.strictEqual(authFailures.maxRows({ AUTH_FAILURE_MAX_ROWS: '5' }), 100);
  assert.strictEqual(authFailures.maxRows({ AUTH_FAILURE_MAX_ROWS: '9999999' }), 100000);
});

test('Aufbewahrung: Eintraege ausserhalb der Frist werden beim naechsten Eintrag geloescht', () => {
  const env = { AUTH_FAILURE_RETENTION_DAYS: '7' };
  authFailures.record({ ip: '203.0.113.1', reason: 'password' }, { env, now: NOW - 10 * DAY });
  authFailures.record({ ip: '203.0.113.2', reason: 'password' }, { env, now: NOW - 6 * DAY });
  assert.ok(allRows().some((r) => r.ip === '203.0.113.1'), 'vor dem naechsten Eintrag noch vorhanden (Frist relativ zu dessen Zeitpunkt)');
  authFailures.record({ ip: '203.0.113.3', reason: 'password' }, { env, now: NOW });
  const ips = allRows().map((r) => r.ip);
  assert.ok(!ips.includes('203.0.113.1'), '10 Tage alt -> geloescht');
  assert.ok(ips.includes('203.0.113.2') && ips.includes('203.0.113.3'));
});

test('Aufbewahrung: Hoechstzahl begrenzt die Tabelle (neueste bleiben)', () => {
  const env = { AUTH_FAILURE_MAX_ROWS: '100', AUTH_FAILURE_RETENTION_DAYS: '365' };
  for (let i = 0; i < 130; i++) authFailures.record({ ip: `198.51.100.${i % 250}`, reason: 'password' }, { env, now: NOW + i * 1000 });
  const rows = allRows();
  assert.strictEqual(rows.length, 100);
  assert.strictEqual(rows[0].at, new Date(NOW + 129 * 1000).toISOString(), 'neuester Eintrag bleibt erhalten');
});

test('Aufbewahrung: prune() ohne neuen Eintrag (Agent-Job) setzt die Frist ebenfalls durch', () => {
  authFailures.prune({ env: { AUTH_FAILURE_RETENTION_DAYS: '1' }, now: NOW + 10 * DAY });
  assert.strictEqual(allRows().length, 0);
  const src = fs.readFileSync(path.join(ROOT, 'server', 'agent.js'), 'utf8');
  assert.match(src, /require\('\.\/lib\/authFailures'\)\.prune\(\)/);
  assert.match(src, /setInterval\(pruneAuthFailures,/);
});

/* ------------------------------------------------------------------ Whitelist */

test('Whitelist: nur feste Felder; Passwort, MFA-Code, Token, Header, unbekannter Name werden nie gespeichert', () => {
  const rec = authFailures.record({
    ip: '::ffff:203.0.113.50', via: 'socket', reason: 'password', mode: 'session',
    user: 'Hunter2-Passwort-im-Benutzerfeld', userKnown: false,
    password: 'Geheim!Passwort123', mfa: '123456', recoveryCode: 'abcd-efgh', token: 'ghp_' + 'TESTNOTAREALGITHUBTOKEN',
    headers: { authorization: 'Basic YWRtaW46Z2VoZWlt' }, body: { password: 'x' },
  }, { now: NOW + 20 * DAY });
  assert.deepStrictEqual(Object.keys(rec).sort(), ['at', 'ip', 'ipVersion', 'mode', 'proxyIp', 'reason', 'user', 'userKnown', 'via']);
  assert.strictEqual(rec.ip, '203.0.113.50');
  assert.strictEqual(rec.ipVersion, 4);
  assert.strictEqual(rec.user, null);
  assert.strictEqual(rec.userKnown, false);
  const dump = JSON.stringify(db.get()._raw.prepare('SELECT * FROM auth_failures').all());
  for (const secret of ['Hunter2', 'Geheim!Passwort123', '123456', 'abcd-efgh', 'ghp_', 'YWRtaW46', 'authorization']) {
    assert.ok(!dump.includes(secret), `${secret} darf nicht gespeichert werden`);
  }
});

test('Whitelist: gefaelschte Werte fuer via/reason/mode werden auf sichere Standards gesetzt; proxyIp nur bei XFF', () => {
  const r1 = authFailures.sanitize({ ip: 'kein-ip', via: 'evil', reason: 'rm -rf', mode: 'root', proxy: '10.0.0.1' }, NOW);
  assert.deepStrictEqual([r1.ip, r1.via, r1.reason, r1.mode, r1.proxyIp], [null, 'socket', 'password', 'session', null]);
  const r2 = authFailures.sanitize({ ip: '2001:DB8::7', via: 'x-forwarded-for', proxy: '::ffff:10.0.0.1', user: 'Admin', userKnown: true, reason: 'mfa' }, NOW);
  assert.deepStrictEqual([r2.ip, r2.ipVersion, r2.proxyIp, r2.user, r2.userKnown, r2.reason], ['2001:db8::7', 6, '10.0.0.1', 'admin', true, 'mfa']);
});

/* ------------------------------------------------------------------ Migration + Read-only */

test('m006: Tabelle auth_failures mit erwarteten Spalten; Upgrade von Schema 5 ergaenzt sie', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m006-'));
  const code = (body) => execFileSync(process.execPath, ['--no-warnings', '-e', `
    const d = require(${JSON.stringify(path.join(ROOT, 'server', 'lib', 'db.js'))}).get(); ${body}`],
  { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' }, encoding: 'utf8' });
  const cols = JSON.parse(code("process.stdout.write(JSON.stringify(d._raw.prepare('PRAGMA table_info(auth_failures)').all().map((c) => c.name)));"));
  assert.deepStrictEqual(cols, ['rowid', 'at', 'ip', 'ipVersion', 'via', 'proxyIp', 'user', 'userKnown', 'reason', 'mode']);
  code("d._raw.exec('DROP TABLE auth_failures; DELETE FROM schema_migrations WHERE id = 6;'); d._raw.close();");
  const migs = JSON.parse(code("process.stdout.write(JSON.stringify({ m: d._raw.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id), t: !!d._raw.prepare(\"SELECT 1 FROM sqlite_master WHERE name='auth_failures'\").get() }));"));
  assert.ok(migs.m.includes(6) && migs.t, 'm006 wird beim Neustart nachgezogen');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only-Modus: Login-Protokoll lesbar, Schreiben abgewiesen, fehlende Tabelle = leer', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m006-ro-'));
  const dbjs = JSON.stringify(path.join(ROOT, 'server', 'lib', 'db.js'));
  execFileSync(process.execPath, ['--no-warnings', '-e', `const d = require(${dbjs}).get();
    d.insertAuthFailure({ at: '2026-12-31T11:00:00.000Z', ip: '203.0.113.9', ipVersion: 4, via: 'socket', reason: 'password', mode: 'session' });
    d._raw.exec('PRAGMA wal_checkpoint(TRUNCATE)'); d._raw.close();`], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' } });
  const r = JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', `const d = require(${dbjs}).get();
    let w; try { d.insertAuthFailure({}); w = 'ERLAUBT'; } catch (e) { w = e.code; }
    let p; try { d.pruneAuthFailures({ before: 'x' }); p = 'ERLAUBT'; } catch (e) { p = e.code; }
    process.stdout.write(JSON.stringify({ n: d.listAuthFailures({}).length, w, p }));`],
  { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '1' }, encoding: 'utf8' }));
  assert.deepStrictEqual(r, { n: 1, w: 'SERVNIX_DB_READONLY', p: 'SERVNIX_DB_READONLY' });
  fs.rmSync(dir, { recursive: true, force: true });
});

/* ------------------------------------------------------------------ echter Server */

function startServer({ port, host = '127.0.0.1', env }) {
  const child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), HOST: host, SERVNIX_DATA_DIR: DATA, SERVNIX_DB_READONLY: '',
      RATE_LIMIT_MAX_REQUESTS: '100000', DASHBOARD_MAX_LOGIN_FAILURES: '100000', TRUSTED_PROXIES: '', ...env },
    stdio: ['ignore', 'ignore', 'ignore'],
  });
  children.push(child);
  return child;
}

async function waitUp(base, attempts = 100) {
  for (let i = 0; i < attempts; i++) {
    try { await fetch(base + '/api/health', { signal: AbortSignal.timeout(1000) }); return; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error(`Server ${base} nicht erreichbar`);
}

async function login(base, body, headers = {}) {
  return fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: base, ...headers }, body: JSON.stringify(body) });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const latest = () => allRows()[0];

const PORT = 45000 + (process.pid % 3000);
const S_SESSION = `http://127.0.0.1:${PORT}`;
const S_PROXY = `http://127.0.0.1:${PORT + 1}`;
const S_BASIC = `http://127.0.0.1:${PORT + 2}`;

const PASSWORD_IN_USERNAME = 'MeinEchtesPasswort!2026';
let mfaSecret;

test('Server-Setup: Benutzer (inkl. MFA) und drei Server (Session, Session hinter Proxy, Basic)', async () => {
  // Synthetische Eintraege der Einheitstests (teils mit Zukunfts-Zeitstempel) entfernen.
  db.get()._raw.exec('DELETE FROM auth_failures');
  identity.createUser({ username: 'admin', password: 'adminPass123!', role: 'admin' });
  identity.createUser({ username: 'mfauser', password: 'mfaPass123!', role: 'readonly' });
  mfaSecret = identity.beginMfaEnrollment('mfauser', { password: 'mfaPass123!' }).secret;
  assert.ok(identity.confirmMfa('mfauser', totp.totp(mfaSecret)), 'MFA-Bestaetigung');
  startServer({ port: PORT, env: { AUTH_MODE: 'session' } });
  // Oeffentlicher Reverse-Proxy: Clients mit oeffentlicher IP ausdruecklich erlaubt (Etappe 8).
  startServer({ port: PORT + 1, env: { AUTH_MODE: 'session', TRUSTED_PROXIES: '127.0.0.1', DASHBOARD_PUBLIC_ACCESS: 'true' } });
  startServer({ port: PORT + 2, env: { AUTH_MODE: 'basic', DASHBOARD_USER: 'admin', DASHBOARD_PASSWORD_HASH: hashPassword('basicPass123!') } });
  await Promise.all([waitUp(S_SESSION), waitUp(S_PROXY), waitUp(S_BASIC)]);
});

test('Session: falsches Passwort -> normalisierte Socket-IP, bekannter Benutzer, kein Passwort gespeichert', async () => {
  const r = await login(S_SESSION, { username: 'admin', password: 'FalschesPasswort!99' });
  assert.strictEqual(r.status, 401);
  await sleep(50);
  const row = latest();
  assert.deepStrictEqual({ ip: row.ip, ipVersion: row.ipVersion, via: row.via, proxyIp: row.proxyIp, user: row.user, userKnown: row.userKnown, reason: row.reason, mode: row.mode },
    { ip: '127.0.0.1', ipVersion: 4, via: 'socket', proxyIp: null, user: 'admin', userKnown: true, reason: 'password', mode: 'session' });
});

test('Session: Passwort im Benutzerfeld -> weder im Login-Protokoll noch in der Audit-Kette', async () => {
  const r = await login(S_SESSION, { username: PASSWORD_IN_USERNAME, password: 'irgendwas123' });
  assert.strictEqual(r.status, 401);
  await sleep(50);
  const row = latest();
  assert.strictEqual(row.user, null);
  assert.strictEqual(row.userKnown, false);
  const raw = db.get()._raw;
  const dump = JSON.stringify([raw.prepare('SELECT * FROM auth_failures').all(), raw.prepare('SELECT * FROM events').all()]);
  assert.ok(!dump.includes(PASSWORD_IN_USERNAME), 'die Eingabe darf nirgends gespeichert werden');
  assert.ok(!dump.includes('FalschesPasswort!99') && !dump.includes('irgendwas123'), 'Passwoerter nie');
  const audit = raw.prepare("SELECT evidence FROM events WHERE type = 'auth-login-failure' ORDER BY rowid DESC LIMIT 1").get();
  assert.match(audit.evidence, /user=\(unbekannt\)/);
});

test('Session: gefaelschter X-Forwarded-For OHNE Trusted Proxy wird ignoriert', async () => {
  await login(S_SESSION, { username: 'admin', password: 'falsch-falsch' }, { 'X-Forwarded-For': '1.1.1.1' });
  await sleep(50);
  const row = latest();
  assert.strictEqual(row.ip, '127.0.0.1');
  assert.strictEqual(row.via, 'socket');
});

test('Session hinter Trusted Proxy: echte Client-IP aus X-Forwarded-For, vorangestellte Faelschung ignoriert', async () => {
  await login(S_PROXY, { username: 'admin', password: 'falsch-falsch' }, { 'X-Forwarded-For': '1.1.1.1, 203.0.113.44' });
  await sleep(50);
  const row = latest();
  assert.deepStrictEqual([row.ip, row.via, row.proxyIp], ['203.0.113.44', 'x-forwarded-for', '127.0.0.1']);
  await login(S_PROXY, { username: 'admin', password: 'falsch-falsch' }, { 'X-Forwarded-For': '2001:DB8:0:0::44' });
  await sleep(50);
  assert.deepStrictEqual([latest().ip, latest().ipVersion], ['2001:db8::44', 6]);
});

test('Session: falscher MFA-Code -> reason "mfa", MFA-Code nicht gespeichert', async () => {
  const wrong = totp.totp(mfaSecret) === '000000' ? '111111' : '000000';
  const r = await login(S_SESSION, { username: 'mfauser', password: 'mfaPass123!', mfa: wrong });
  assert.strictEqual(r.status, 401);
  await sleep(50);
  const row = latest();
  assert.deepStrictEqual([row.user, row.userKnown, row.reason], ['mfauser', true, 'mfa']);
  assert.ok(!JSON.stringify(db.get()._raw.prepare('SELECT * FROM auth_failures').all()).includes(wrong));
});

test('Basic: falsche Zugangsdaten werden protokolliert, die normale Browser-Challenge (ohne Zugangsdaten) nicht', async () => {
  const before = allRows().length;
  const challenge = await fetch(S_BASIC + '/api/v1/agent/status');
  assert.strictEqual(challenge.status, 401);
  await sleep(50);
  assert.strictEqual(allRows().length, before, 'Anfrage ohne Zugangsdaten ist kein Fehlversuch');
  const bad = await fetch(S_BASIC + '/api/v1/agent/status', { headers: { Authorization: 'Basic ' + Buffer.from(`admin:${PASSWORD_IN_USERNAME}`).toString('base64') } });
  assert.strictEqual(bad.status, 401);
  const unknown = await fetch(S_BASIC + '/api/v1/agent/status', { headers: { Authorization: 'Basic ' + Buffer.from(`${PASSWORD_IN_USERNAME}:x`).toString('base64') } });
  assert.strictEqual(unknown.status, 401);
  await sleep(50);
  const rows = allRows().slice(0, 2);
  assert.deepStrictEqual(rows.map((r) => [r.mode, r.user, r.userKnown, r.ip]), [['basic', null, false, '127.0.0.1'], ['basic', 'admin', true, '127.0.0.1']]);
  assert.ok(!JSON.stringify(db.get()._raw.prepare('SELECT * FROM auth_failures').all()).includes(PASSWORD_IN_USERNAME));
});

test('IPv6: Login-Fehlversuch ueber ::1 wird als kanonische IPv6 gespeichert', async (t) => {
  const v6ok = await new Promise((resolve) => {
    const s = net.createServer();
    let settled = false;
    const finish = (value) => { if (settled) return; settled = true; clearTimeout(timer); resolve(value); };
    const timer = setTimeout(() => { try { s.close(); } catch { /* bereits geschlossen */ } finish(false); }, 1000);
    s.once('error', () => finish(false));
    try { s.listen(0, '::1', () => s.close(() => finish(true))); } catch { finish(false); }
  });
  if (!v6ok) { t.skip('IPv6-Loopback in dieser Umgebung nicht verfuegbar'); return; }
  const base = `http://[::1]:${PORT + 3}`;
  startServer({ port: PORT + 3, host: '::1', env: { AUTH_MODE: 'session' } });
  try { await waitUp(base, 10); } catch { t.skip('IPv6-HTTP-Loopback in dieser Umgebung nicht erreichbar'); return; }
  await login(base, { username: 'admin', password: 'falsch-v6' });
  await sleep(50);
  assert.deepStrictEqual([latest().ip, latest().ipVersion, latest().via], ['::1', 6, 'socket']);
});

/* ------------------------------------------------------------------ Sentinel */

test('Sentinel SN-DASH-001: nutzt das Login-Protokoll, gruppiert nach Quell-IP – auch im Basic-Modus', async () => {
  const sentinel = require('../server/lib/sentinel');
  const now = Date.now();
  const rows = Array.from({ length: 7 }, (_, i) => ({ at: new Date(now - i * 20000).toISOString(), ip: '203.0.113.70', userKnown: false, user: null }));
  const res = await sentinel.runOnce({
    now, env: { AUTH_MODE: 'basic', SENTINEL_NGINX_ACCESS_LOGS: path.join(DATA, 'fehlt.log'), SENTINEL_AUTH_LOGS: path.join(DATA, 'fehlt.log') },
    deps: {
      run: async () => ({ ok: false, stdout: '', stderr: 'n/a' }), commandExists: async () => false, fs,
      events: { list: () => [] }, authFailures: async () => rows,
      network: { connections: async () => ({ available: false }) },
      baseline: { diff: async () => ({ hasBaseline: false, categories: {} }) }, checks: {},
    },
    state: { cache: {} }, store: require('../server/lib/sentinel/store').memory(), audit: () => {}, isAllowlisted: () => false, selfIps: [],
  });
  assert.strictEqual(res.run.sources['dashboard-auth'].status, 'available');
  assert.strictEqual(res.run.sources['dashboard-auth'].origin, 'auth-failures');
  const d = res.detections.find((x) => x.scenarioId === 'SN-DASH-001');
  assert.ok(d, 'SN-DASH-001 muss feuern');
  assert.strictEqual(d.entityKey, '203.0.113.70');
});
