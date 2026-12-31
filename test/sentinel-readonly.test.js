'use strict';

/**
 * Read-only-Nachweis (Hardening):
 * Ein lesender Sentinel-Lauf (CLI ohne --persist bzw. SERVNIX_DB_READONLY=1)
 * darf im Datenordner NICHTS veraendern und NICHTS erzeugen:
 *   - keine neue Datei (auch keine SQLite-Hilfsdateien -wal/-shm),
 *   - kein Datenordner, keine Migration,
 *   - keine Aenderung an Inhalt (Hash), Groesse, mtime oder ctime irgendeiner Datei,
 *   - keine Schema- oder Datenaenderung.
 *
 * Der Fingerabdruck liest den Datenordner AUSSCHLIESSLICH ueber das
 * Dateisystem. Schema und Daten werden aus einer eigenen Kopie gelesen - der
 * Test selbst oeffnet die Datenbank im Datenordner nie mit SQLite.
 * (atime = Zugriffszeit wird bewusst nicht verglichen: reines Lesen darf sie
 * je nach Mount-Option aktualisieren.)
 *
 * Geprueft wird mit der ECHTEN CLI als eigenem Prozess; das Test-Access-Log
 * enthaelt einen echten Angriff, es gaebe also etwas zu speichern. Die
 * Gegenprobe (--persist) zeigt, dass der Fingerabdruck Aenderungen erkennt.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync, spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'server', 'cli-sentinel.js');
const DB_JS = path.join(ROOT, 'server', 'lib', 'db.js');
const EVENTS_JS = path.join(ROOT, 'server', 'lib', 'events.js');

let sqlite = null;
try { sqlite = require('node:sqlite'); } catch { sqlite = null; }

// Anzahl der Migrationen direkt aus db.js (das Laden oeffnet keine Datenbank).
const ALL_MIGRATIONS = (() => {
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `process.stdout.write(String(require(${JSON.stringify(path.join(__dirname, '..', 'server', 'lib', 'db.js'))}).MIGRATIONS_COUNT))`],
    { env: { ...process.env, SERVNIX_DB_READONLY: '1', SERVNIX_DATA_DIR: path.join(os.tmpdir(), `servnix-ro-count-${process.pid}`) }, encoding: 'utf8' });
  return Array.from({ length: Number(out) }, (_, i) => i + 1);
})();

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

const holders = [];
after(() => {
  for (const h of holders) { try { h.kill('SIGKILL'); } catch { /* egal */ } }
  try { fs.rmSync(FIXTURE_DIR, { recursive: true, force: true }); } catch { /* egal */ }
});

function cliEnv(dataDir) {
  const env = { ...process.env, SERVNIX_DATA_DIR: dataDir, SENTINEL_NGINX_ACCESS_LOGS: ACCESS_LOG,
    SENTINEL_AUTH_LOGS: path.join(FIXTURE_DIR, 'fehlt.log'), AUTH_MODE: 'basic' };
  delete env.SERVNIX_DB_READONLY; // die CLI muss den Modus SELBST setzen
  return env;
}

function runCli(dataDir, args = ['--json']) {
  const r = spawnSync(process.execPath, ['--no-warnings', CLI, ...args], { env: cliEnv(dataDir), encoding: 'utf8', timeout: 60000 });
  assert.strictEqual(r.status, 0, `CLI-Exit ${r.status}: ${r.stderr}`);
  return args.includes('--json') ? JSON.parse(r.stdout) : r.stdout;
}

/** Erzeugt eine Datenbank im Normalmodus (wie Agent/Dashboard) in einem frischen Prozess und schliesst sie. */
function prepareDb(dir, code) {
  execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const events = require(${JSON.stringify(EVENTS_JS)});
    const d = db.get();
    ${code}
    d._raw.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    d._raw.close();
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' } });
}

/** Startet einen Prozess, der die Datenbank wie ein laufender Agent offen haelt. */
async function startHolder(dir, code = '') {
  const child = spawn(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const events = require(${JSON.stringify(EVENTS_JS)});
    const d = db.get();
    d._raw.exec('PRAGMA wal_autocheckpoint = 0');   // frische Daten bleiben im WAL
    ${code}
    process.stdout.write('ready\\n');
    process.stdin.resume();
    process.stdin.on('end', () => { try { d._raw.close(); } catch {} process.exit(0); });
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' }, stdio: ['pipe', 'pipe', 'inherit'] });
  holders.push(child);
  await new Promise((resolve, reject) => {
    let buf = '';
    child.stdout.on('data', (c) => { buf += c; if (buf.includes('ready')) resolve(); });
    child.on('exit', (code) => reject(new Error(`Holder beendet (${code})`)));
  });
  return child;
}

async function stopHolder(child) {
  await new Promise((resolve) => { child.on('exit', resolve); child.stdin.end(); });
}

const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

/** Liest Schema/Daten aus einer EIGENEN Kopie (der Datenordner wird dabei nur gelesen). */
function contentFromCopy(dir) {
  const src = path.join(dir, 'servnix.db');
  if (!fs.existsSync(src)) return null;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-inspect-'));
  try {
    if (fs.existsSync(src + '-wal')) fs.copyFileSync(src + '-wal', path.join(tmp, 'c.db-wal'));
    fs.copyFileSync(src, path.join(tmp, 'c.db'));
    const d = new sqlite.DatabaseSync(path.join(tmp, 'c.db'), { readOnly: true });
    try {
      const out = {
        schema: d.prepare('SELECT type, name, sql FROM sqlite_master ORDER BY type, name').all().map((r) => `${r.type}:${r.name}:${r.sql}`),
        migrations: d.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id),
        rows: {},
      };
      for (const t of d.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all()) {
        out.rows[t.name] = d.prepare(`SELECT count(*) AS n FROM ${t.name}`).get().n;
      }
      return out;
    } finally { d.close(); }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

/** Fingerabdruck: alle Dateien (inkl. -wal/-shm) mit Groesse, mtime, ctime, Hash + Schema/Daten. */
function fingerprint(dir) {
  if (!fs.existsSync(dir)) return { exists: false };
  const files = {};
  for (const name of fs.readdirSync(dir).sort()) {
    const p = path.join(dir, name);
    const st = fs.statSync(p);
    files[name] = st.isFile() ? { size: st.size, mtimeMs: st.mtimeMs, ctimeMs: st.ctimeMs, sha: sha(fs.readFileSync(p)) } : { dir: true, mtimeMs: st.mtimeMs };
  }
  const dirStat = fs.statSync(dir);
  return { exists: true, dirMtimeMs: dirStat.mtimeMs, dirCtimeMs: dirStat.ctimeMs, files, content: contentFromCopy(dir) };
}

/* ------------------------------------------------------------------ CLI-Faelle */

test('Read-only: ohne vorhandene Datenbank legt die CLI NICHTS an', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-empty-'));
  const before = fingerprint(dir);
  const out = runCli(dir);
  assert.deepStrictEqual(fingerprint(dir), before, 'Datenordner muss leer und unberuehrt bleiben');
  assert.deepStrictEqual(fs.readdirSync(dir), []);
  assert.deepStrictEqual(out.database, { readOnly: true, exists: false, snapshot: false, schemaVersion: null, migrations: ALL_MIGRATIONS.length });
  assert.ok(out.detections.length > 0, 'der Angriff wurde erkannt - haette also gespeichert werden koennen');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only: ohne vorhandenen Datenordner wird auch kein Ordner angelegt', { skip: !sqlite }, () => {
  const dir = path.join(os.tmpdir(), `servnix-ro-missing-${process.pid}-${Date.now()}`);
  runCli(dir);
  assert.strictEqual(fs.existsSync(dir), false);
});

test('Read-only: geschlossene DB – KEINE Hilfsdatei (-wal/-shm), keine Aenderung an Dateien, mtime, ctime, Schema, Daten', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-closed-'));
  prepareDb(dir, "events.record({ source: 'guard-ssh', type: 'ip-blocked', severity: 'high', sourceIp: '203.0.113.7', evidence: ['alt'] });");
  for (const f of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dir, f), { force: true }); // "Agent laeuft nicht"
  const before = fingerprint(dir);
  assert.deepStrictEqual(Object.keys(before.files), ['servnix.db']);

  const out = runCli(dir);
  runCli(dir, []); // auch die Textausgabe
  const afterFp = fingerprint(dir);
  assert.deepStrictEqual(Object.keys(afterFp.files), ['servnix.db'], 'es darf keine Datei hinzukommen - auch kein -wal/-shm');
  assert.deepStrictEqual(afterFp, before);
  assert.strictEqual(out.database.snapshot, true);
  assert.strictEqual(out.database.schemaVersion, ALL_MIGRATIONS.length);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only: alte Datenbank (Schema 4) wird NICHT migriert und bleibt in jeder Hinsicht unveraendert', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-v4-'));
  prepareDb(dir, `
    events.record({ source: 'guard-ssh', type: 'ip-blocked', severity: 'high', sourceIp: '203.0.113.7', evidence: ['alt'] });
    d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DROP TABLE IF EXISTS auth_failures; DELETE FROM schema_migrations WHERE id >= 5;');
  `);
  for (const f of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dir, f), { force: true });
  const before = fingerprint(dir);
  assert.deepStrictEqual(before.content.migrations, [1, 2, 3, 4]);

  const out = runCli(dir);
  assert.deepStrictEqual(fingerprint(dir), before, 'keinerlei Aenderung an Dateien, Zeiten, Schema, Migrationen oder Daten');
  assert.strictEqual(out.database.schemaVersion, 4);
  assert.ok(out.detections.length > 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Read-only bei LAUFENDEM Agenten: nichts geaendert (auch -wal/-shm, mtime, ctime) – und frische WAL-Daten sind sichtbar', { skip: !sqlite }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-live-'));
  prepareDb(dir, '');
  const holder = await startHolder(dir, `
    for (let i = 0; i < 5; i++) events.record({ source: 'agent', type: 'wal-only-' + i, severity: 'info' });
    d.sentinelUpsertIncident({ incidentId: 'live-1', dedupKey: 'SN-WEB-004|sourceIp|203.0.113.81', scenarioId: 'SN-WEB-004',
      entityType: 'sourceIp', entityKey: '203.0.113.81', status: 'open', severity: 'medium', confidence: 0.6,
      firstSeen: '2026-12-31T10:00:00.000Z', lastSeen: '2026-12-31T10:00:00.000Z', detections: 1, suppressed: 0,
      createdAt: '2026-12-31T10:00:00.000Z', updatedAt: '2026-12-31T10:00:00.000Z' });
  `);
  try {
    const before = fingerprint(dir);
    assert.ok(before.files['servnix.db-wal'] && before.files['servnix.db-wal'].size > 0, 'frische Daten liegen im WAL des laufenden Agenten');

    runCli(dir);
    // Ein lesender Prozess sieht auch die Daten, die NUR im WAL stehen.
    const seen = JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', `
      const db = require(${JSON.stringify(DB_JS)});
      const d = db.get();
      process.stdout.write(JSON.stringify({ snapshot: d.snapshot, events: d.listEvents(100).filter((e) => e.type.startsWith('wal-only-')).length, incident: !!d.sentinelGetIncident('live-1') }));
    `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '1' }, encoding: 'utf8' }));
    assert.deepStrictEqual(seen, { snapshot: true, events: 5, incident: true });

    assert.deepStrictEqual(fingerprint(dir), before, 'Dateien des laufenden Agenten unveraendert (Inhalt, Groesse, mtime, ctime)');
  } finally {
    await stopHolder(holder);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Read-only: Snapshot liegt ausserhalb des Datenordners, ist privat (0700/0600) und wird beim Beenden geloescht', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-snapinfo-'));
  prepareDb(dir, '');
  for (const f of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dir, f), { force: true });
  const r = JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', `
    const fs = require('fs'); const path = require('path');
    const db = require(${JSON.stringify(DB_JS)});
    const d = db.get();
    const snapDir = d.snapshotDir;
    const mode = (p) => (fs.statSync(p).mode & 0o777).toString(8);
    process.stdout.write(JSON.stringify({ snapDir, existsWhileOpen: fs.existsSync(snapDir), dirMode: mode(snapDir), fileMode: mode(path.join(snapDir, 'snapshot.db')) }));
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '1' }, encoding: 'utf8' }));
  assert.ok(r.snapDir, 'Snapshot-Ordner muss bekannt sein');
  assert.ok(!path.resolve(r.snapDir).startsWith(path.resolve(dir)), 'Snapshot darf nicht im Datenordner liegen');
  assert.strictEqual(r.existsWhileOpen, true);
  assert.strictEqual(r.dirMode, '700');
  assert.strictEqual(r.fileMode, '600');
  assert.strictEqual(fs.existsSync(r.snapDir), false, 'Snapshot wird beim Prozessende geloescht');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Gegenprobe: --persist migriert und schreibt – der Fingerabdruck erkennt Aenderungen', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-persist-'));
  prepareDb(dir, "d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DROP TABLE IF EXISTS auth_failures; DELETE FROM schema_migrations WHERE id >= 5;');");
  const before = fingerprint(dir);
  runCli(dir, ['--persist', '--json']);
  const afterFp = fingerprint(dir);
  assert.notDeepStrictEqual(afterFp, before);
  assert.deepStrictEqual(afterFp.content.migrations, ALL_MIGRATIONS);
  assert.ok(afterFp.content.rows.sentinel_incidents > 0, 'mit --persist werden die erkannten Incidents gespeichert');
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
  prepareDb(dir, "d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DROP TABLE IF EXISTS auth_failures; DELETE FROM schema_migrations WHERE id >= 5;');");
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

test('db Normalmodus bleibt unveraendert: ohne SERVNIX_DB_READONLY wird wie bisher direkt geoeffnet und migriert', { skip: !sqlite }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ro-normal-'));
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const d = db.get();
    process.stdout.write(JSON.stringify({ readOnly: d.readOnly === true, snapshot: d.snapshot === true, backend: d.backend, isReadOnly: db.isReadOnly() }));
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' }, encoding: 'utf8' });
  assert.deepStrictEqual(JSON.parse(out), { readOnly: false, snapshot: false, backend: 'sqlite', isReadOnly: false });
  assert.deepStrictEqual(fingerprint(dir).content.migrations, ALL_MIGRATIONS);
  fs.rmSync(dir, { recursive: true, force: true });
});
