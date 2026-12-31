'use strict';

/**
 * Phase 1e – Read-only-Nachweis:
 * Ein lesender Sentinel-Lauf (CLI ohne --persist bzw. SERVNIX_DB_READONLY=1)
 * darf die Datenbank NICHT veraendern: keine neue Datei, kein Datenordner,
 * keine Migration, keine Schema- und keine Datenaenderung.
 *
 * Geprueft wird mit der ECHTEN CLI als eigenem Prozess. Das Test-Access-Log
 * enthaelt einen echten Angriff - wuerde die CLI schreiben, haette sie etwas
 * zu speichern. Die Gegenprobe (--persist) beweist, dass der Test Aenderungen
 * ueberhaupt erkennt.
 *
 * Bekannte, dokumentierte Ausnahme: Oeffnet man eine SQLite-Datenbank im
 * WAL-Modus lesend, waehrend kein anderer Prozess sie offen haelt, legt SQLite
 * seine Hilfsdateien -wal (leer) und -shm (Lese-Index) an. Sie enthalten weder
 * Daten noch Schema; die Datenbankdatei selbst bleibt bit-identisch. Im Betrieb
 * existieren sie ohnehin, weil der Agent die Datenbank offen haelt.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const { test } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'server', 'cli-sentinel.js');
const DB_JS = path.join(ROOT, 'server', 'lib', 'db.js');
const EVENTS_JS = path.join(ROOT, 'server', 'lib', 'events.js');

let sqlite = null;
try { sqlite = require('node:sqlite'); } catch { sqlite = null; }

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function clf(t) {
  const d = new Date(t); const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`;
}

const FIXTURE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-fixture-'));
const ACCESS_LOG = path.join(FIXTURE_DIR, 'access.log');
{
  const now = Date.now();
  const lines = [];
  for (let i = 0; i < 25; i++) lines.push(`203.0.113.80 - - [${clf(now - i * 4000)}] "GET /.env HTTP/1.1" 404 10 "-" "nikto"`);
  fs.writeFileSync(ACCESS_LOG, lines.join('\n') + '\n');
}

function cliEnv(dataDir, extra = {}) {
  const env = { ...process.env, SERVNIX_DATA_DIR: dataDir, SENTINEL_NGINX_ACCESS_LOGS: ACCESS_LOG,
    SENTINEL_AUTH_LOGS: path.join(FIXTURE_DIR, 'fehlt.log'), AUTH_MODE: 'basic', ...extra };
  delete env.SERVNIX_DB_READONLY; // die CLI muss den Modus SELBST setzen
  return env;
}

function runCli(dataDir, args = ['--json']) {
  const r = spawnSync(process.execPath, ['--no-warnings', CLI, ...args], { env: cliEnv(dataDir), encoding: 'utf8', timeout: 60000 });
  assert.strictEqual(r.status, 0, `CLI-Exit ${r.status}: ${r.stderr}`);
  return args.includes('--json') ? JSON.parse(r.stdout) : r.stdout;
}

/** Erzeugt eine Datenbank im Normalmodus (wie Agent/Dashboard) in einem frischen Prozess. */
function prepareDb(dir, code) {
  execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const events = require(${JSON.stringify(EVENTS_JS)});
    const d = db.get();
    ${code}
    d._raw.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    d._raw.close();
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' } });
  // Zustand "Agent laeuft nicht": keine SQLite-Hilfsdateien.
  for (const f of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dir, f), { force: true });
}

const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

/** Fingerabdruck: Dateiliste, Hash der DB-Datei, Schema, Migrationen, Zeilen je Tabelle. */
function fingerprint(dir) {
  if (!fs.existsSync(dir)) return { exists: false };
  const files = fs.readdirSync(dir).sort();
  const dbFile = path.join(dir, 'servnix.db');
  const fp = { exists: true, files: files.filter((f) => !/-(wal|shm)$/.test(f)) };
  if (!fs.existsSync(dbFile)) return fp;
  fp.dbHash = sha(dbFile);
  const d = new sqlite.DatabaseSync(dbFile, { readOnly: true });
  try {
    fp.schema = d.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").all().map((r) => `${r.type}:${r.name}:${r.sql}`);
    fp.migrations = d.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id);
    fp.rows = {};
    for (const t of d.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all()) {
      fp.rows[t.name] = d.prepare(`SELECT count(*) AS n FROM ${t.name}`).get().n;
    }
    fp.userVersion = d.prepare('PRAGMA user_version').get().user_version;
  } finally { d.close(); }
  return fp;
}

function walIsEmpty(dir) {
  const wal = path.join(dir, 'servnix.db-wal');
  return !fs.existsSync(wal) || fs.statSync(wal).size === 0;
}

/* ------------------------------------------------------------------ CLI-Faelle */

test('Read-only: ohne vorhandene Datenbank legt die CLI NICHTS an', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-empty-'));
  const out = runCli(dir);
  assert.deepStrictEqual(fs.readdirSync(dir), [], 'Datenordner muss leer bleiben');
  assert.deepStrictEqual(out.database, { readOnly: true, exists: false, schemaVersion: null, migrations: 5 });
  assert.ok(out.detections.length > 0, 'der Angriff wurde erkannt - haette also gespeichert werden koennen');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only: ohne vorhandenen Datenordner wird auch kein Ordner angelegt', { skip: !sqlite }, () => {
  const dir = path.join(os.tmpdir(), `servnix-ro-missing-${process.pid}-${Date.now()}`);
  runCli(dir);
  assert.strictEqual(fs.existsSync(dir), false);
});

test('Read-only: alte Datenbank (Schema 4) wird NICHT migriert – Datei, Schema und Daten unveraendert', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-v4-'));
  prepareDb(dir, `
    events.record({ source: 'guard-ssh', type: 'ip-blocked', severity: 'high', sourceIp: '203.0.113.7', evidence: ['alt'] });
    d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DELETE FROM schema_migrations WHERE id = 5;');
  `);
  const before = fingerprint(dir);
  assert.deepStrictEqual(before.migrations, [1, 2, 3, 4]);

  const out = runCli(dir);
  const after = fingerprint(dir);
  assert.deepStrictEqual(after, before, 'keinerlei Aenderung an Datei, Schema, Migrationen oder Daten');
  assert.ok(walIsEmpty(dir), 'eine evtl. angelegte -wal-Datei muss leer sein');
  assert.strictEqual(out.database.schemaVersion, 4);
  assert.strictEqual(out.database.readOnly, true);
  assert.ok(out.detections.length > 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only: aktuelle Datenbank mit Sentinel-Daten bleibt bit-identisch', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-v5-'));
  prepareDb(dir, `
    d.sentinelUpsertIncident({ incidentId: 'alt-1', dedupKey: 'SN-WEB-004|sourceIp|203.0.113.80', scenarioId: 'SN-WEB-004',
      entityType: 'sourceIp', entityKey: '203.0.113.80', status: 'open', severity: 'medium', confidence: 0.6,
      firstSeen: '2026-12-31T10:00:00.000Z', lastSeen: '2026-12-31T10:00:00.000Z', detections: 1, suppressed: 0,
      createdAt: '2026-12-31T10:00:00.000Z', updatedAt: '2026-12-31T10:00:00.000Z' });
    d.sentinelInsertRun({ runId: 'alt-run', startedAt: '2026-12-31T10:00:00.000Z' });
  `);
  const before = fingerprint(dir);
  assert.deepStrictEqual(before.migrations, [1, 2, 3, 4, 5]);
  assert.strictEqual(before.rows.sentinel_incidents, 1);

  runCli(dir);
  runCli(dir, []); // auch die Textausgabe
  const after = fingerprint(dir);
  assert.deepStrictEqual(after, before);
  assert.ok(walIsEmpty(dir));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Gegenprobe: --persist migriert und schreibt – der Fingerabdruck erkennt Aenderungen', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-persist-'));
  prepareDb(dir, "d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DELETE FROM schema_migrations WHERE id = 5;');");
  const before = fingerprint(dir);
  runCli(dir, ['--persist', '--json']);
  const after = fingerprint(dir);
  assert.notDeepStrictEqual(after, before);
  assert.deepStrictEqual(after.migrations, [1, 2, 3, 4, 5]);
  assert.ok(after.rows.sentinel_incidents > 0, 'mit --persist werden die erkannten Incidents gespeichert');
  fs.rmSync(dir, { recursive: true, force: true });
});

/* ------------------------------------------------------------------ Read-only-API von db.js */

function inReadOnlyProcess(dir, code) {
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const r = (() => { ${code} })();
    process.stdout.write(JSON.stringify(r));
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '1' }, encoding: 'utf8' });
  return JSON.parse(out);
}

test('db Read-only-Modus: jede Schreibmethode wirft SERVNIX_DB_READONLY, Lesen fehlender Tabellen ist ehrlich leer', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-api-'));
  prepareDb(dir, "d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DELETE FROM schema_migrations WHERE id = 5;');");
  const before = fingerprint(dir);
  const r = inReadOnlyProcess(dir, `
    const d = db.get();
    const writes = {};
    for (const m of ['insertEvent', 'saveBaseline', 'recordAction', 'setActionState', 'upsertIncident', 'setIncidentStatus',
      'sentinelUpsertIncident', 'sentinelInsertRun', 'sentinelPruneRuns']) {
      try { d[m]({}); writes[m] = 'ERLAUBT'; } catch (e) { writes[m] = e.code || e.message; }
    }
    let lateSwitch;
    try { db.setReadOnly(false); lateSwitch = 'ERLAUBT'; } catch (e) { lateSwitch = 'abgewiesen'; }
    return {
      readOnly: d.readOnly, schemaVersion: d.schemaVersion, isReadOnly: db.isReadOnly(), writes, lateSwitch,
      sentinelList: d.sentinelListIncidents(10, {}), sentinelRuns: d.sentinelListRuns(5),
      sentinelLatest: d.sentinelFindLatestByKey('x'), events: d.listEvents(10).length,
    };
  `);
  assert.strictEqual(r.readOnly, true);
  assert.strictEqual(r.isReadOnly, true);
  assert.strictEqual(r.schemaVersion, 4);
  for (const [m, v] of Object.entries(r.writes)) assert.strictEqual(v, 'SERVNIX_DB_READONLY', `${m} muss abgewiesen werden`);
  assert.strictEqual(r.lateSwitch, 'abgewiesen', 'Modus darf nach dem Oeffnen nicht mehr umgeschaltet werden');
  assert.deepStrictEqual(r.sentinelList, []);
  assert.deepStrictEqual(r.sentinelRuns, []);
  assert.strictEqual(r.sentinelLatest, null);
  assert.deepStrictEqual(fingerprint(dir), before);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('db Read-only-Modus: auch events.record() kann nichts schreiben', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-events-'));
  prepareDb(dir, "events.record({ source: 'agent', type: 'agent-start', severity: 'info' });");
  const before = fingerprint(dir);
  const r = inReadOnlyProcess(dir, `
    const events = require(${JSON.stringify(EVENTS_JS)});
    let res; try { events.record({ source: 'x', type: 'y', severity: 'info' }); res = 'ERLAUBT'; } catch (e) { res = e.code; }
    return { res, chain: events.verifyChain() };
  `);
  assert.strictEqual(r.res, 'SERVNIX_DB_READONLY');
  assert.strictEqual(r.chain.ok, true);
  assert.deepStrictEqual(fingerprint(dir), before);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('db Normalmodus bleibt unveraendert: ohne SERVNIX_DB_READONLY wird wie bisher migriert', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-normal-'));
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const d = db.get();
    process.stdout.write(JSON.stringify({ readOnly: d.readOnly === true, backend: d.backend, isReadOnly: db.isReadOnly() }));
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' }, encoding: 'utf8' });
  assert.deepStrictEqual(JSON.parse(out), { readOnly: false, backend: 'sqlite', isReadOnly: false });
  assert.deepStrictEqual(fingerprint(dir).migrations, [1, 2, 3, 4, 5]);
  fs.rmSync(dir, { recursive: true, force: true });
});
