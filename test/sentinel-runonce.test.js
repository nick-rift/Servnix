'use strict';

/**
 * Phase 1e – runOnce() und Agent-Job End-to-End (rules-only):
 *   - Erkennung -> Speicherung -> Audit, ohne KI/API-Key/Internet
 *   - Deduplizierung und Cooldown ueber mehrere Laeufe
 *   - Fehlerisolierung (Quelle, Exec, Store, Audit, Laufprotokoll, Ueberlappung)
 *   - Secret-Redaction bis in Datenbank und Audit
 *   - KEINE Firewall-, Sperr- oder Apply-Aufrufe (Laufzeit-Spione + statisch)
 *   - ehrliche leere Zustaende
 *   - Agent-Job: gekapselt, Fehler stoppen weder Agent noch spaetere Laeufe
 *
 * Alle Quellen sind injiziert (keine echten Systemlogs). Eigener Datenordner.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test } = require('node:test');
const assert = require('node:assert');

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-sentinel-runonce-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;

/* ----------------------------------------------------------------------------
   Laufzeit-Spione: Firewall-, Sperr- und Aktionsmodule werden ersetzt, BEVOR
   irgendein Sentinel-Modul geladen wird. Jeder Aufruf wird protokolliert und
   wirft - der Sentinel darf keinen einzigen davon ausloesen.
   ---------------------------------------------------------------------------- */
const FORBIDDEN_MODULES = ['actions', 'blocklist', 'shield', 'fwCommandQueue', 'firewall', 'firewallProvider',
  'opnsense', 'sophos', 'privilegedHelper', 'exec', 'protectionMode'];
const FORBIDDEN_CALLS = [];
for (const m of FORBIDDEN_MODULES) {
  const p = require.resolve(`../server/lib/${m}`);
  require.cache[p] = {
    id: p, filename: p, loaded: true, children: [], paths: [],
    exports: new Proxy({}, {
      get(_, key) {
        if (typeof key === 'symbol' || key === 'then' || key === '__esModule') return undefined;
        return (...args) => { FORBIDDEN_CALLS.push(`${m}.${String(key)}(${JSON.stringify(args).slice(0, 80)})`); throw new Error(`verbotener Aufruf ${m}.${String(key)}`); };
      },
    }),
  };
}

const db = require('../server/lib/db');
const events = require('../server/lib/events');
const correlation = require('../server/lib/correlation');
const sentinel = require('../server/lib/sentinel');
const storeLib = require('../server/lib/sentinel/store');
const incidents = require('../server/lib/sentinel/incidents');
const { SCENARIOS } = require('../server/lib/sentinel/scenarios');

/* ------------------------------------------------------------------ Helfer */

const NOW = Date.parse('2026-12-31T12:00:00.000Z');
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function clf(t) {
  const d = new Date(t); const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`;
}

const SECRETS = {
  apiKey: ['sk-proj', 'TEST', 'NOT', 'A', 'REAL', 'KEY', 'RUNONCE'].join('-'),
  password: 'Hunter2SuperSecret',
  jwt: ['eyJ' + 'TESTHEADER', 'TESTPAYLOAD', 'NOTAREALSIGNATURE'].join('.'),
};

/** Access-Log: Scanner `ip` klappert 30 sensible Pfade ab (404, sqlmap); dazu ein normaler Besucher. */
function writeAccessLog(file, ip, now = NOW) {
  const paths = ['/.env', '/.git/config', '/wp-login.php', '/phpmyadmin/', '/backup.sql', '/.aws/credentials'];
  const lines = [];
  for (let i = 0; i < 30; i++) {
    lines.push(`${ip} - - [${clf(now - (30 - i) * 5000)}] "GET ${paths[i % paths.length]}?api_key=${SECRETS.apiKey}&password=${SECRETS.password} HTTP/1.1" 404 153 "-" "sqlmap/1.7 Authorization: Bearer ${SECRETS.jwt}"`);
  }
  lines.push(`198.51.100.7 - - [${clf(now - 2000)}] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"`);
  fs.writeFileSync(file, lines.join('\n') + '\n');
}

function fakeDeps(over = {}) {
  return {
    run: over.run || (async () => ({ ok: false, stdout: '', stderr: 'in diesem Test nicht verfuegbar' })),
    commandExists: async () => false,
    fs,
    events: { list: () => [] },
    network: { connections: over.connections || (async () => ({ available: false })) },
    baseline: { diff: async () => ({ hasBaseline: false, categories: {} }) },
    checks: { checkHttp: async () => ({ name: 'http', status: 'ok' }), checkTls: async () => ({ name: 'tls', status: 'ok' }) },
  };
}

function envFor(accessLog) {
  return {
    SENTINEL_NGINX_ACCESS_LOGS: accessLog,
    SENTINEL_AUTH_LOGS: path.join(DATA, 'gibt-es-nicht.log'),
    AUTH_MODE: 'basic',
  };
}

let SEQ = 0;
const newId = () => `id-${++SEQ}`;

function baseOpts(over = {}) {
  const log = path.join(DATA, `access-${++SEQ}.log`);
  writeAccessLog(log, over.ip || '203.0.113.50', over.now || NOW);
  return {
    now: NOW, env: envFor(log), deps: fakeDeps(), state: { cache: {}, synHistory: [], webHistory: [] },
    isAllowlisted: () => false, selfIps: [], newId, audit: () => {}, ...over, _log: log,
  };
}

const byIp = (store, ip) => store.list(1000, {}).filter((i) => i.entityKey === ip);

/* ------------------------------------------------------------------ Ende-zu-Ende */

test('runOnce: rules-only Ende-zu-Ende – Erkennung, Speicherung, Laufprotokoll, ohne KI/Key/Internet', async () => {
  const store = storeLib.memory();
  const audits = [];
  const o = baseOpts({ ip: '203.0.113.50', store, audit: (a) => audits.push(a) });
  const res = await sentinel.runOnce(o);
  assert.ok(res.run, 'Lauf muss ein Protokoll liefern');
  assert.strictEqual(res.run.mode, 'rules-only');
  assert.deepStrictEqual(res.run.errors, []);
  assert.strictEqual(res.run.sources.nginx.status, 'available');

  const mine = byIp(store, '203.0.113.50');
  assert.ok(mine.length >= 1, 'der Scanner muss mindestens einen Incident erzeugen');
  assert.ok(mine.some((i) => i.scenarioId === 'SN-WEB-004'), 'Zugriffe auf sensible Pfade muessen erkannt werden');
  assert.ok(!byIp(store, '198.51.100.7').length, 'der normale Besucher darf keinen Incident erzeugen');
  assert.strictEqual(res.run.opened, mine.length);
  assert.strictEqual(store.listRuns(1)[0].runId, res.run.runId);

  for (const i of mine) {
    assert.strictEqual(i.status, 'open');
    assert.strictEqual(i.recommendation.auto, false, 'Empfehlungen sind nie automatisch');
    assert.ok(i.confidence > 0 && i.confidence <= 0.95);
  }
  assert.strictEqual(audits.length, mine.length);
  assert.ok(audits.every((a) => a.type === 'sentinel-incident-opened' && a.source === 'sentinel'));
  assert.deepStrictEqual(FORBIDDEN_CALLS, []);
});

test('runOnce: Deduplizierung – zweiter Lauf aktualisiert, legt nichts doppelt an, kein zweites Audit', async () => {
  const store = storeLib.memory();
  const audits = [];
  const o = baseOpts({ ip: '203.0.113.51', store, audit: (a) => audits.push(a) });
  const r1 = await sentinel.runOnce(o);
  const r2 = await sentinel.runOnce({ ...o, now: NOW + 60000 });
  const mine = byIp(store, '203.0.113.51');
  assert.ok(r1.run.opened > 0);
  assert.strictEqual(r2.run.opened, 0, 'kein neuer Incident im zweiten Lauf');
  assert.strictEqual(r2.run.updated, r1.run.opened);
  assert.strictEqual(mine.length, r1.run.opened, 'genau ein Incident je dedupKey');
  assert.strictEqual(new Set(mine.map((i) => i.dedupKey)).size, mine.length);
  assert.ok(mine.every((i) => i.detections === 2));
  assert.strictEqual(audits.filter((a) => a.type === 'sentinel-incident-opened').length, r1.run.opened);
});

test('runOnce: Cooldown – nach "resolved" wird unterdrueckt statt neu geoeffnet', async () => {
  const store = storeLib.memory();
  const o = baseOpts({ ip: '203.0.113.52', store });
  const r1 = await sentinel.runOnce(o);
  for (const i of byIp(store, '203.0.113.52')) {
    const t = incidents.transition(i, 'resolved', { now: NOW + 30000 });
    assert.ok(t.ok, t.error);
    store.upsert(t.incident);
  }
  const r2 = await sentinel.runOnce({ ...o, now: NOW + 60000 });
  assert.strictEqual(r2.run.opened, 0);
  assert.strictEqual(r2.run.suppressed, r1.run.opened);
  const mine = byIp(store, '203.0.113.52');
  assert.strictEqual(mine.length, r1.run.opened, 'kein neuer Incident im Cooldown');
  assert.ok(mine.every((i) => i.status === 'resolved' && i.suppressed === 1));
});

/* ------------------------------------------------------------------ Fehlerisolierung */

test('Fehlerisolierung: eine abstuerzende Quelle stoppt den Lauf nicht', async () => {
  const store = storeLib.memory();
  const o = baseOpts({ ip: '203.0.113.53', store, deps: fakeDeps({ connections: async () => { throw new Error('ss kaputt'); } }) });
  const res = await sentinel.runOnce(o);
  assert.strictEqual(res.run.sources.connections.status, 'unavailable');
  assert.match(res.run.sources.connections.reason, /ss kaputt/);
  assert.ok(byIp(store, '203.0.113.53').length > 0, 'andere Quellen werden weiter ausgewertet');
});

test('Fehlerisolierung: werfender Befehlsaufruf macht nur die betroffenen Quellen "unavailable"', async () => {
  const store = storeLib.memory();
  const o = baseOpts({ ip: '203.0.113.54', store, deps: fakeDeps({ run: async () => { throw new Error('exec kaputt'); } }) });
  const res = await sentinel.runOnce(o);
  for (const id of ['sshd', 'auth', 'kernel-scan']) assert.strictEqual(res.run.sources[id].status, 'unavailable', id);
  assert.ok(byIp(store, '203.0.113.54').length > 0);
});

test('Fehlerisolierung: Speicherfehler bei einem Incident – Rest wird gespeichert, Fehler protokolliert', async () => {
  const mem = storeLib.memory();
  let first = true;
  const store = { ...mem, upsert(inc) { if (first) { first = false; throw new Error('Platte voll'); } return mem.upsert(inc); } };
  const o = baseOpts({ ip: '203.0.113.55', store });
  const res = await sentinel.runOnce(o);
  assert.ok(res.run.errors.some((e) => /Speichern .*Platte voll/.test(e)));
  assert.strictEqual(byIp(mem, '203.0.113.55').length, res.detections.filter((d) => d.entityKey === '203.0.113.55').length - 1);
  assert.strictEqual(mem.listRuns(1)[0].runId, res.run.runId, 'Laufprotokoll wird trotzdem geschrieben');
});

test('Fehlerisolierung: werfendes Audit verhindert die Speicherung nicht', async () => {
  const store = storeLib.memory();
  const o = baseOpts({ ip: '203.0.113.56', store, audit: () => { throw new Error('Audit-Log gesperrt'); } });
  const res = await sentinel.runOnce(o);
  assert.ok(res.run.errors.some((e) => /Audit: Audit-Log gesperrt/.test(e)));
  assert.ok(byIp(store, '203.0.113.56').length > 0);
});

test('Fehlerisolierung: fehlschlagendes Laufprotokoll wirft nicht', async () => {
  const mem = storeLib.memory();
  const store = { ...mem, insertRun() { throw new Error('runs gesperrt'); } };
  const res = await sentinel.runOnce(baseOpts({ ip: '203.0.113.57', store }));
  assert.ok(res.run.errors.some((e) => /Laufprotokoll: runs gesperrt/.test(e)));
});

test('Fehlerisolierung: ueberlappende Laeufe – der zweite wird uebersprungen, danach geht es normal weiter', async () => {
  const store = storeLib.memory();
  let release;
  const gate = new Promise((r) => { release = r; });
  const slow = baseOpts({ ip: '203.0.113.58', store, deps: fakeDeps({ connections: async () => { await gate; return { available: false }; } }) });
  delete slow.state; // globaler Laufzeitzustand -> Ueberlappungsschutz aktiv
  const p1 = sentinel.runOnce(slow);
  const second = await sentinel.runOnce({ ...slow, deps: fakeDeps() });
  assert.strictEqual(second.skipped, true);
  release();
  const first = await p1;
  assert.ok(first.run);
  const third = await sentinel.runOnce({ ...slow, deps: fakeDeps(), now: NOW + 60000 });
  assert.ok(third.run && !third.skipped);
});

/* ------------------------------------------------------------------ Secret-Redaction */

test('Secret-Redaction: API-Key, Passwort und Bearer-Token erreichen weder Datenbank noch Audit', async () => {
  const store = storeLib.create(db);
  const audits = [];
  await sentinel.runOnce(baseOpts({ ip: '203.0.113.59', store, audit: (a) => audits.push(a) }));
  const raw = db.get()._raw;
  const dump = JSON.stringify([
    raw.prepare('SELECT * FROM sentinel_incidents').all(),
    raw.prepare('SELECT * FROM sentinel_runs').all(),
    audits,
  ]);
  assert.ok(dump.includes('203.0.113.59'), 'die Beweise selbst muessen gespeichert sein');
  for (const [name, secret] of Object.entries(SECRETS)) {
    assert.ok(!dump.includes(secret), `${name} darf nicht gespeichert werden`);
  }
  assert.ok(!dump.includes(SECRETS.jwt.split('.')[1]), 'auch kein JWT-Fragment');
});

/* ------------------------------------------------------------------ Audit-Kette */

test('Audit: Standardpfad schreibt nur sentinel-* in die manipulationssichere Event-Kette – Korrelation bleibt still', async () => {
  const before = events.list(1000).length;
  const o = baseOpts({ ip: '203.0.113.60', store: storeLib.create(db) });
  delete o.audit; // Standard-Audit (events.record) verwenden
  const res = await sentinel.runOnce(o);
  const added = events.list(1000).slice(0, events.list(1000).length - before);
  assert.strictEqual(added.length, res.run.opened);
  assert.ok(added.every((e) => e.type === 'sentinel-incident-opened' && e.source === 'sentinel'));
  assert.strictEqual(events.verifyChain().ok, true);
  const signalTypes = new Set(correlation.RULES.flatMap((r) => r.signals));
  assert.ok(added.every((e) => !signalTypes.has(e.type)), 'kein Sentinel-Audit darf ein Korrelations-Signal sein');
  assert.deepStrictEqual(correlation.correlate(events.list(1000), NOW + 1000), [], 'keine Korrelation -> keine versteckte Auto-Sperre');
});

/* ------------------------------------------------------------------ Keine Aktionen */

test('Keine Firewall-/Sperr-/Apply-Aufrufe zur Laufzeit (alle Laeufe dieser Datei)', () => {
  assert.deepStrictEqual(FORBIDDEN_CALLS, []);
});

test('Keine Firewall-/Sperr-/Apply-Aufrufe im Code (statische Pruefung aller Sentinel-Dateien + CLI)', () => {
  const dir = path.join(__dirname, '..', 'server', 'lib', 'sentinel');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).map((f) => path.join(dir, f));
  files.push(path.join(__dirname, '..', 'server', 'cli-sentinel.js'));
  const forbiddenRequire = /require\(\s*['"](?:\.\.\/|\.\/lib\/)(actions|blocklist|shield|fwCommandQueue|firewall|firewallProvider|opnsense|sophos|privilegedHelper|protectionMode)['"]\s*\)/;
  const forbiddenText = /\bblockIp\b|\bunblockIp\b|actions\.apply|\.engage\(|servnix-firewall|\bnft\s|child_process|fwCommandQueue/;
  for (const f of files) {
    const src = fs.readFileSync(f, 'utf8');
    assert.ok(!forbiddenRequire.test(src), `${path.basename(f)} laedt ein Firewall-/Aktionsmodul`);
    assert.ok(!forbiddenText.test(src), `${path.basename(f)} enthaelt einen Sperr-/Firewall-/Apply-Aufruf`);
  }
});

/* ------------------------------------------------------------------ Empty States */

test('Empty State: ohne nutzbare Quellen -> 0 Detections, kein Incident, jedes Scenario mit ehrlichem Grund', async () => {
  const store = storeLib.memory();
  const res = await sentinel.runOnce({
    now: NOW, env: { SENTINEL_NGINX_ACCESS_LOGS: path.join(DATA, 'fehlt.log'), SENTINEL_AUTH_LOGS: path.join(DATA, 'fehlt-auch.log') },
    deps: fakeDeps(), state: { cache: {} }, store, isAllowlisted: () => false, selfIps: [], newId, audit: () => {},
  });
  assert.strictEqual(res.detections.length, 0);
  assert.strictEqual(store.list(1000, {}).length, 0);
  assert.strictEqual(res.run.sources.nginx.status, 'unavailable');
  const st = Object.values(res.run.scenarios);
  assert.strictEqual(st.length, SCENARIOS.length);
  for (const s of st) {
    assert.notStrictEqual(s.status, 'active');
    assert.ok(s.reason, 'jeder nicht aktive Status braucht einen Grund');
  }
  const status = sentinel.status({ store, now: NOW });
  assert.strictEqual(status.mode, 'rules-only');
  assert.strictEqual(status.autoActions, false);
  assert.strictEqual(status.incidents.open, 0);
  assert.ok(status.lastRun, 'auch ein Lauf ohne Treffer wird ehrlich protokolliert');
});

test('Empty State: ohne jeden Lauf meldet status() nichts Gruenes, sondern einen Hinweis', () => {
  const status = sentinel.status({ store: storeLib.memory(), env: {}, now: NOW });
  assert.strictEqual(status.lastRun, null);
  assert.strictEqual(status.stale, null);
  assert.match(status.note, /Noch kein Sentinel-Lauf/);
  assert.strictEqual(status.ai.status, 'not_implemented');
  assert.strictEqual(status.incidents.open, 0);
});

/* ------------------------------------------------------------------ Agent-Job */

function fakeTimers() {
  const t = { timeouts: [], intervals: [], unrefs: 0 };
  const handle = () => ({ unref() { t.unrefs++; } });
  t.api = {
    setTimeout(fn, ms) { t.timeouts.push({ fn, ms }); return handle(); },
    setInterval(fn, ms) { t.intervals.push({ fn, ms }); return handle(); },
  };
  return t;
}
const quietLog = () => { const l = { lines: [], errors: [] }; l.log = (...a) => l.lines.push(a.join(' ')); l.error = (...a) => l.errors.push(a.join(' ')); return l; };

test('Agent-Job: startet ersten Lauf nach 20 s und dann im Intervall; Timer blockieren den Prozess nicht', () => {
  const t = fakeTimers();
  const log = quietLog();
  const r = sentinel.startJob({ env: { SENTINEL_INTERVAL_SECONDS: '90' }, timers: t.api, log, runner: async () => {} });
  assert.strictEqual(r.started, true);
  assert.strictEqual(t.timeouts[0].ms, 20000);
  assert.strictEqual(t.intervals[0].ms, 90000);
  assert.strictEqual(t.unrefs, 2);
  assert.ok(log.lines.some((l) => /rules-only/.test(l)));
});

test('Agent-Job: SENTINEL_ENABLED=false startet nichts', () => {
  const t = fakeTimers();
  const r = sentinel.startJob({ env: { SENTINEL_ENABLED: 'false' }, timers: t.api, log: quietLog(), runner: async () => { throw new Error('darf nicht laufen'); } });
  assert.strictEqual(r.started, false);
  assert.strictEqual(t.timeouts.length + t.intervals.length, 0);
});

test('Agent-Job: Intervall hat eine Untergrenze von 15 s (kein Dauerfeuer)', () => {
  const t = fakeTimers();
  sentinel.startJob({ env: { SENTINEL_INTERVAL_SECONDS: '1' }, timers: t.api, log: quietLog(), runner: async () => {} });
  assert.strictEqual(t.intervals[0].ms, 15000);
});

test('Agent-Job: geworfene und abgelehnte Fehler werden nur protokolliert – spaetere Laeufe laufen weiter', async () => {
  const t = fakeTimers();
  const log = quietLog();
  let calls = 0;
  const runner = () => {
    calls++;
    if (calls === 1) throw new Error('synchron kaputt');
    if (calls === 2) return Promise.reject(new Error('asynchron kaputt'));
    return Promise.resolve();
  };
  const r = sentinel.startJob({ env: {}, timers: t.api, log, runner });
  await assert.doesNotReject(r.tick());
  await assert.doesNotReject(r.tick());
  await assert.doesNotReject(t.intervals[0].fn());
  assert.strictEqual(calls, 3);
  assert.ok(log.errors.some((e) => /synchron kaputt/.test(e)));
  assert.ok(log.errors.some((e) => /asynchron kaputt/.test(e)));
});

test('Agent-Job: agent.js startet den Sentinel gekapselt; die bestehenden Jobs bleiben erhalten', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'server', 'agent.js'), 'utf8');
  assert.match(src, /try\s*\{\s*require\('\.\/lib\/sentinel'\)\.startJob\(\);\s*\}\s*catch\s*\(e\)\s*\{[^}]*Agent laeuft weiter/);
  for (const job of ['actions.sweepExpired()', 'correlation.run()', 'baseline.diff()', 'runFwQueue', 'updater.checkForUpdate()', 'guard.main()']) {
    assert.ok(src.includes(job), `bestehender Agent-Job fehlt: ${job}`);
  }
});
