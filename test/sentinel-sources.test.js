'use strict';

/**
 * Sentinel Etappe 1a: Collector-Adapter melden ihren Zustand ehrlich und
 * erfinden nie Daten. Alles mit injizierten Fakes - kein Systemzugriff.
 */

const { test } = require('node:test');
const assert = require('node:assert');

const sources = require('../server/lib/sentinel/sources');

const NOW = Date.parse('2026-12-31T15:00:00Z');

/** Fake-Dateisystem: { pfad: inhalt } ; { pfad: { eacces: true } } */
function fakeFs(files = {}) {
  return {
    existsSync: (p) => Object.prototype.hasOwnProperty.call(files, p),
    statSync: (p) => {
      const v = files[p];
      if (v && v.eacces) { const e = new Error('EACCES'); e.code = 'EACCES'; throw e; }
      return { size: Buffer.byteLength(String(v)) };
    },
    openSync: (p) => p,
    readSync: (fd, buf, off, len, pos) => Buffer.from(String(files[fd])).copy(buf, off, pos, pos + len),
    closeSync: () => {},
  };
}

/** Fake-Runner: map "cmd args..." prefix -> result */
function fakeRun(table = {}) {
  const calls = [];
  const fn = async (cmd, args = []) => {
    calls.push([cmd, ...args].join(' '));
    for (const [prefix, res] of Object.entries(table)) {
      if ([cmd, ...args].join(' ').startsWith(prefix)) return typeof res === 'function' ? res(cmd, args) : res;
    }
    return { ok: false, stdout: '', stderr: 'command not found', error: 'ENOENT' };
  };
  fn.calls = calls;
  return fn;
}

function ctx(over = {}) {
  return {
    now: NOW,
    env: over.env || {},
    state: over.state || {},
    maxLines: over.maxLines || 20000,
    lookbackMin: { sshd: 11, auth: 11, 'kernel-scan': 11, 'dashboard-auth': 11 },
    deps: {
      run: over.run || fakeRun(),
      commandExists: over.commandExists || (async () => true),
      fs: over.fs || fakeFs(),
      events: over.events || { list: () => [] },
      network: over.network || { connections: async () => ({ available: false }) },
      baseline: over.baseline || { diff: async () => ({ hasBaseline: false, categories: {} }) },
      checks: over.checks || {},
    },
  };
}

const jline = (msg, at, ident = 'sshd') => JSON.stringify({ MESSAGE: msg, __REALTIME_TIMESTAMP: String(at * 1000), SYSLOG_IDENTIFIER: ident });

test('sources: journald nutzbar -> available, Zeitstempel aus __REALTIME_TIMESTAMP', async () => {
  const run = fakeRun({ 'journalctl -q --no-pager -o json -t sshd': { ok: true, stdout: [jline('Failed password for root from 203.0.113.9 port 1 ssh2', NOW - 1000), 'kaputt{'].join('\n'), stderr: '' } });
  const r = (await sources.collect(['sshd'], ctx({ run }))).sshd;
  assert.strictEqual(r.status, 'available');
  assert.strictEqual(r.origin, 'journalctl');
  assert.strictEqual(r.lines.length, 1, 'kaputte JSON-Zeile verworfen, nicht erfunden');
  assert.strictEqual(r.lines[0].at, NOW - 1000);
});

test('sources: journald ohne Rechte -> Fallback auf auth.log mit niedrigerer Qualitaet', async () => {
  const run = fakeRun({ journalctl: { ok: true, stdout: '', stderr: 'Hint: You are currently not seeing messages from other users and the system.' } });
  const fs = fakeFs({ '/var/log/auth.log': 'Dec 31 15:59:00 host sshd[12]: Failed password for root from 203.0.113.9 port 2 ssh2\nDec 31 15:59:01 host cron[3]: job\n' });
  const r = (await sources.collect(['sshd'], ctx({ run, fs }))).sshd;
  assert.strictEqual(r.status, 'available');
  assert.strictEqual(r.quality, 0.85);
  assert.strictEqual(r.lines.length, 1, 'nur sshd-Zeilen');
  assert.strictEqual(r.lines[0].at, null, 'Zeitstempel liest der Parser');
});

test('sources: keine SSH-Quelle -> unavailable mit Grund, keine Zeilen', async () => {
  const run = fakeRun({ journalctl: { ok: true, stdout: '', stderr: 'No journal files were opened due to insufficient permissions.' } });
  const r = (await sources.collect(['sshd'], ctx({ run }))).sshd;
  assert.strictEqual(r.status, 'unavailable');
  assert.match(r.reason, /Keine SSH-Logquelle/);
  assert.deepStrictEqual(r.lines, []);
});

test('sources: nginx ohne Log und ohne Konfiguration -> not_configured (nicht "ruhig")', async () => {
  const r = (await sources.collect(['nginx'], ctx())).nginx;
  assert.strictEqual(r.status, 'not_configured');
  assert.match(r.reason, /SENTINEL_NGINX_ACCESS_LOGS/);
});

test('sources: nginx explizit konfiguriert, Datei fehlt -> unavailable', async () => {
  const r = (await sources.collect(['nginx'], ctx({ env: { SENTINEL_NGINX_ACCESS_LOGS: '/srv/web/access.log' } }))).nginx;
  assert.strictEqual(r.status, 'unavailable');
  assert.match(r.reason, /fehlt/);
});

test('sources: nginx ohne Leserechte -> unavailable mit Grund', async () => {
  const fs = fakeFs({ '/var/log/nginx/access.log': { eacces: true } });
  const r = (await sources.collect(['nginx'], ctx({ fs }))).nginx;
  assert.strictEqual(r.status, 'unavailable');
  assert.match(r.reason, /Leserechte/);
});

test('sources: Mail ohne SENTINEL_MAIL_LOGS -> not_configured mit Mailcow-Hinweis', async () => {
  const r = (await sources.collect(['mail'], ctx())).mail;
  assert.strictEqual(r.status, 'not_configured');
  assert.match(r.reason, /Mailcow/);
});

test('sources: Dashboard-Logins im Basic-Modus -> not_configured', async () => {
  const r = (await sources.collect(['dashboard-auth'], ctx({ env: { AUTH_MODE: 'basic' } })))['dashboard-auth'];
  assert.strictEqual(r.status, 'not_configured');
  assert.match(r.reason, /AUTH_MODE=session/);
});

test('sources: Dashboard-Logins im Session-Modus lesen nur echte auth-login-failure im Fenster', async () => {
  const events = { list: () => [
    { type: 'auth-login-failure', timestamp: new Date(NOW - 60000).toISOString(), evidence: ['user=admin'], eventId: 'a' },
    { type: 'auth-login-failure', timestamp: new Date(NOW - 3600000).toISOString(), evidence: ['user=old'], eventId: 'b' },
    { type: 'auth-login-success', timestamp: new Date(NOW - 1000).toISOString(), evidence: ['user=admin'], eventId: 'c' },
  ] };
  const r = (await sources.collect(['dashboard-auth'], ctx({ env: { AUTH_MODE: 'session' }, events })))['dashboard-auth'];
  assert.strictEqual(r.status, 'available');
  assert.strictEqual(r.records.length, 1);
  assert.strictEqual(r.records[0].user, 'admin');
  assert.ok(r.warnings.some((w) => /keine Quell-IP/.test(w)), 'ehrlicher Hinweis auf fehlende IP');
});

test('sources: Verbindungen ohne ss -> unavailable; mit ss -> Snapshot', async () => {
  const r1 = (await sources.collect(['connections'], ctx())).connections;
  assert.strictEqual(r1.status, 'unavailable');
  const network = { connections: async () => ({ available: true, states: { synRecv: 3 }, total: 40, talkers: [{ ip: '203.0.113.9', count: 12 }] }) };
  const r2 = (await sources.collect(['connections'], ctx({ network }))).connections;
  assert.strictEqual(r2.status, 'available');
  assert.strictEqual(r2.snapshot.synRecv, 3);
  assert.strictEqual(r2.snapshot.talkers[0].count, 12);
});

test('sources: Drift ohne Baseline -> not_configured; Ergebnis wird gecacht', async () => {
  let calls = 0;
  const baseline = { diff: async () => { calls++; return { hasBaseline: false, categories: {} }; } };
  const state = {};
  const r1 = (await sources.collect(['drift'], ctx({ baseline, state }))).drift;
  assert.strictEqual(r1.status, 'not_configured');
  const r2 = (await sources.collect(['drift'], ctx({ baseline, state }))).drift;
  assert.strictEqual(r2.cached, true);
  assert.strictEqual(calls, 1, 'langsame Quelle nur im eigenen Takt');
});

test('sources: Webchecks gegen localhost -> not_configured (kein falscher Alarm)', async () => {
  for (const url of ['https://localhost', 'http://127.0.0.1:8080', '']) {
    const r = (await sources.collect(['webchecks'], ctx({ env: { SCAN_TARGET_URL: url } }))).webchecks;
    assert.strictEqual(r.status, 'not_configured', url);
  }
});

test('sources: Webchecks gegen echtes Ziel nutzen die bestehenden Checks, mit Verlauf', async () => {
  const checks = {
    checkHttp: async () => ({ name: 'http', status: 'critical', error: 'Timeout' }),
    checkTls: async () => ({ name: 'tls', status: 'ok' }),
    tlsImpl: () => {},
  };
  const state = {};
  const r = (await sources.collect(['webchecks'], ctx({ env: { AVAILABILITY_URL: 'https://example.org' }, checks, state }))).webchecks;
  assert.strictEqual(r.status, 'available');
  assert.strictEqual(r.snapshot.history.length, 1);
  assert.strictEqual(r.snapshot.history[0].http, 'critical');
});

test('sources: failed-units parst nur echte Unit-Namen', async () => {
  const run = fakeRun({ 'systemctl list-units --state=failed': { ok: true, stdout: 'nginx.service loaded failed failed A high performance web server\nnode64-f2b.service loaded failed failed X\n\n', stderr: '' } });
  const r = (await sources.collect(['failed-units'], ctx({ run })))['failed-units'];
  assert.strictEqual(r.status, 'available');
  assert.deepStrictEqual(r.snapshot.units, ['nginx.service', 'node64-f2b.service']);
});

test('sources: eine abstuerzende Quelle stoert die anderen nicht', async () => {
  const network = { connections: async () => { throw new Error('boom'); } };
  const out = await sources.collect(['connections', 'mail'], ctx({ network }));
  assert.strictEqual(out.connections.status, 'unavailable');
  assert.match(out.connections.reason, /boom/);
  assert.strictEqual(out.mail.status, 'not_configured');
});

test('sources: Zeilenlimit je Quelle wird eingehalten', async () => {
  const many = Array.from({ length: 50 }, (_, i) => jline(`Failed password for root from 203.0.113.${i} port 1 ssh2`, NOW - i)).join('\n');
  const run = fakeRun({ journalctl: { ok: true, stdout: many, stderr: '' } });
  const r = (await sources.collect(['sshd'], ctx({ run, maxLines: 10 }))).sshd;
  assert.strictEqual(r.lines.length, 10);
  assert.ok(r.warnings.some((w) => /begrenzt/.test(w)));
});

test('sources: Collector fuehrt ausschliesslich lesende Kommandos aus', async () => {
  const run = fakeRun({ journalctl: { ok: true, stdout: '', stderr: '' }, dmesg: { ok: true, stdout: '' }, systemctl: { ok: true, stdout: '' } });
  await sources.collect(sources.SOURCE_IDS, ctx({ run, env: { AUTH_MODE: 'session' } }));
  const cmds = run.calls.map((c) => c.split(' ')[0]);
  for (const c of cmds) assert.ok(['journalctl', 'dmesg', 'systemctl'].includes(c), c);
  assert.ok(run.calls.filter((c) => c.startsWith('systemctl')).every((c) => /list-units/.test(c)), 'systemctl nur list-units');
  assert.ok(!run.calls.some((c) => /\bnft\b|servnix-firewall|iptables|ufw/.test(c)));
});
