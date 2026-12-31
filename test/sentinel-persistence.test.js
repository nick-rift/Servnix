'use strict';

/**
 * Phase 1e – Persistenz des Sentinel:
 *   - Migration m005_sentinel: Tabellen, Spalten, Idempotenz, Upgrade 4 -> 5,
 *     bestehende Tabellen und Daten bleiben unveraendert
 *   - Store-Vertrag: identisches Verhalten fuer SQLite, Datei-Fallback, In-Memory
 *
 * Jede Pruefung laeuft in einem eigenen Temp-Datenordner. Neustarts werden mit
 * echten Kindprozessen simuliert (frische Modul-Instanz, frische DB-Verbindung).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { test } = require('node:test');
const assert = require('node:assert');

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-sentinel-persist-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;

const ROOT = path.join(__dirname, '..');
const DB_JS = path.join(ROOT, 'server', 'lib', 'db.js');
const db = require('../server/lib/db');
const storeLib = require('../server/lib/sentinel/store');
const ALL_MIGRATIONS = Array.from({ length: db.MIGRATIONS_COUNT }, (_, i) => i + 1);

let sqliteAvailable = true;
try { require('node:sqlite'); } catch { sqliteAvailable = false; }

/** Fuehrt Code in einem frischen Node-Prozess mit eigenem Datenordner aus und liefert JSON. */
function inFreshProcess(dir, code) {
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `
    const db = require(${JSON.stringify(DB_JS)});
    const out = (async () => { ${code} })();
    out.then((v) => process.stdout.write(JSON.stringify(v === undefined ? null : v)), (e) => { console.error(e); process.exit(1); });
  `], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' }, encoding: 'utf8' });
  return JSON.parse(out || 'null');
}

const SCHEMA_CODE = `
  const d = db.get();
  const raw = d._raw;
  const tables = raw.prepare("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
  const migrations = raw.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id);
  const cols = (t) => raw.prepare('PRAGMA table_info(' + t + ')').all().map((c) => c.name);
  const counts = {};
  for (const t of tables) counts[t.name] = raw.prepare('SELECT count(*) AS n FROM ' + t.name).get().n;
  const sentinelIncidentCols = tables.some((t) => t.name === 'sentinel_incidents') ? cols('sentinel_incidents') : [];
  const sentinelRunCols = tables.some((t) => t.name === 'sentinel_runs') ? cols('sentinel_runs') : [];
  raw.close();
  return { tables, migrations, counts, sentinelIncidentCols, sentinelRunCols };
`;

/* ------------------------------------------------------------------ Migration */

test('m005: frische Datenbank erhaelt alle 5 Migrationen und beide Sentinel-Tabellen', { skip: !sqliteAvailable }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m005-fresh-'));
  const s = inFreshProcess(dir, SCHEMA_CODE);
  assert.deepStrictEqual(s.migrations, ALL_MIGRATIONS);
  assert.ok(db.MIGRATIONS_COUNT >= 6, 'm005 (Sentinel) und m006 (Login-Protokoll) vorhanden');
  const names = s.tables.map((t) => t.name);
  for (const t of ['events', 'baseline', 'actions', 'incidents', 'sentinel_incidents', 'sentinel_runs']) assert.ok(names.includes(t), `Tabelle ${t} fehlt`);
  for (const c of ['incidentId', 'dedupKey', 'scenarioId', 'status', 'severity', 'confidence', 'firstSeen', 'lastSeen',
    'detections', 'peakCount', 'suppressed', 'evidence', 'confidenceBreakdown', 'recommendation', 'closedAt', 'reopenedFrom']) {
    assert.ok(s.sentinelIncidentCols.includes(c), `Spalte sentinel_incidents.${c} fehlt`);
  }
  for (const c of ['runId', 'startedAt', 'finishedAt', 'durationMs', 'sources', 'scenarios', 'detections', 'opened', 'updated', 'suppressed', 'errors']) {
    assert.ok(s.sentinelRunCols.includes(c), `Spalte sentinel_runs.${c} fehlt`);
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

test('m005: idempotent – mehrere Neustarts fuehren zu keinem doppelten oder veraenderten Schema', { skip: !sqliteAvailable }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m005-idem-'));
  const a = inFreshProcess(dir, SCHEMA_CODE);
  const b = inFreshProcess(dir, SCHEMA_CODE);
  const c = inFreshProcess(dir, SCHEMA_CODE);
  assert.deepStrictEqual(b.migrations, ALL_MIGRATIONS);
  assert.deepStrictEqual(b, a);
  assert.deepStrictEqual(c, a);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('m005: Upgrade von Schema 4 – bestehende Tabellen, Daten und Hash-Kette bleiben unveraendert', { skip: !sqliteAvailable }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m005-upgrade-'));
  // Datenbank auf Stand 4 (vor dem Sentinel) mit echten Altdaten herstellen.
  const before = inFreshProcess(dir, `
    const d = db.get();
    const events = require(${JSON.stringify(path.join(ROOT, 'server', 'lib', 'events.js'))});
    events.record({ source: 'guard-ssh', type: 'ip-blocked', severity: 'high', confidence: 0.9, sourceIp: '203.0.113.7', evidence: ['alt'] });
    events.record({ source: 'agent', type: 'agent-start', severity: 'info' });
    d.upsertIncident({ incidentId: 'legacy-1', ruleKey: 'bruteforce_scan', entityType: 'sourceIp', entityKey: '203.0.113.7',
      createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z', windowStart: null, windowEnd: null,
      severity: 'high', confidence: 0.9, status: 'open', eventIds: [], evidence: [], reasoning: 'alt', confidenceBreakdown: [] });
    d._raw.exec('DROP TABLE sentinel_incidents; DROP TABLE sentinel_runs; DROP TABLE IF EXISTS auth_failures; DELETE FROM schema_migrations WHERE id >= 5;');
    return (() => { ${SCHEMA_CODE} })();
  `);
  assert.deepStrictEqual(before.migrations, [1, 2, 3, 4]);
  assert.ok(!before.tables.some((t) => t.name.startsWith('sentinel_')));

  // Neustart mit neuem Code: m005 wird nachgezogen.
  const after = inFreshProcess(dir, `
    const events = require(${JSON.stringify(path.join(ROOT, 'server', 'lib', 'events.js'))});
    const chain = events.verifyChain();
    const legacy = db.get().getIncident('legacy-1');
    const s = (() => { ${SCHEMA_CODE} })();
    return { ...s, chain, legacy };
  `);
  assert.deepStrictEqual(after.migrations, ALL_MIGRATIONS);
  assert.ok(after.tables.some((t) => t.name === 'sentinel_incidents'));
  // Bestehende Tabellen: identische Definition und identische Zeilenzahl.
  for (const t of before.tables) {
    const now = after.tables.find((x) => x.name === t.name);
    assert.ok(now, `Tabelle ${t.name} verschwunden`);
    assert.strictEqual(now.sql, t.sql, `Definition von ${t.name} veraendert`);
    if (t.name !== 'schema_migrations') assert.strictEqual(after.counts[t.name], before.counts[t.name], `Zeilen in ${t.name} veraendert`);
  }
  assert.strictEqual(after.chain.ok, true, 'Hash-Kette der Events muss nach dem Upgrade intakt sein');
  assert.strictEqual(after.chain.count, 2);
  assert.strictEqual(after.legacy && after.legacy.reasoning, 'alt');
  assert.strictEqual(after.counts.sentinel_incidents, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

/* ------------------------------------------------------------------ Store-Vertrag */

function inc(id, over = {}) {
  return {
    incidentId: id, dedupKey: over.dedupKey || `SN-SSH-001|sourceIp|${id}`, scenarioId: over.scenarioId || 'SN-SSH-001',
    entityType: 'sourceIp', entityKey: id, affectedService: 'ssh', status: over.status || 'open',
    severity: over.severity || 'high', confidence: 0.7, firstSeen: '2026-12-31T10:00:00.000Z',
    lastSeen: over.lastSeen || '2026-12-31T10:05:00.000Z', lastDetectedAt: '2026-12-31T10:05:00.000Z',
    detections: over.detections || 1, lastCount: 9, peakCount: 9, threshold: 8, windowSec: 600, suppressed: 0,
    evidence: [{ at: '2026-12-31T10:04:00.000Z', line: 'Failed password for root from 203.0.113.9 port 4242' }],
    confidenceBreakdown: [{ factor: 'base', value: 0.85 }],
    recommendation: { type: 'block_ip', target: id, auto: false, requiresApproval: true },
    details: { ports: [22] }, sources: [{ id: 'sshd', origin: 'journalctl' }],
    createdAt: '2026-12-31T10:00:00.000Z', updatedAt: over.updatedAt || '2026-12-31T10:05:00.000Z',
    closedAt: over.closedAt || null, reopenedFrom: null,
  };
}

function storeContract(label, makeStore) {
  test(`Store (${label}): upsert/get, JSON-Felder unveraendert zurueck`, () => {
    const s = makeStore();
    s.upsert(inc('203.0.113.10'));
    const got = s.get('203.0.113.10');
    assert.ok(got);
    assert.deepStrictEqual(got.evidence, inc('203.0.113.10').evidence);
    assert.deepStrictEqual(got.recommendation, { type: 'block_ip', target: '203.0.113.10', auto: false, requiresApproval: true });
    assert.deepStrictEqual(got.details, { ports: [22] });
    assert.strictEqual(got.status, 'open');
    assert.strictEqual(s.get('gibt-es-nicht'), null);
  });

  test(`Store (${label}): erneutes upsert aktualisiert denselben Datensatz (keine Duplikate)`, () => {
    const s = makeStore();
    s.upsert(inc('203.0.113.11'));
    s.upsert({ ...inc('203.0.113.11'), detections: 3, severity: 'critical', updatedAt: '2026-12-31T10:09:00.000Z' });
    const all = s.list(1000, {}).filter((x) => x.incidentId === '203.0.113.11');
    assert.strictEqual(all.length, 1);
    assert.strictEqual(all[0].detections, 3);
    assert.strictEqual(all[0].severity, 'critical');
  });

  test(`Store (${label}): findLatest liefert den juengsten Incident je dedupKey`, () => {
    const s = makeStore();
    const key = `SN-WEB-004|sourceIp|${label}`;
    s.upsert(inc(`${label}-alt`, { dedupKey: key, status: 'resolved', closedAt: '2026-12-31T09:00:00.000Z' }));
    s.upsert(inc(`${label}-neu`, { dedupKey: key }));
    assert.strictEqual(s.findLatest(key).incidentId, `${label}-neu`);
    assert.strictEqual(s.findLatest('gibt-es-nicht'), null);
  });

  test(`Store (${label}): list filtert nach Status und Scenario, neueste zuerst, Limit greift`, () => {
    const s = makeStore();
    s.upsert(inc(`${label}-a`, { scenarioId: 'SN-SCAN-001', status: 'acknowledged', updatedAt: '2026-12-31T11:00:00.000Z' }));
    s.upsert(inc(`${label}-b`, { scenarioId: 'SN-SCAN-001', status: 'acknowledged', updatedAt: '2026-12-31T11:05:00.000Z' }));
    const ack = s.list(100, { status: 'acknowledged', scenarioId: 'SN-SCAN-001' }).filter((x) => x.incidentId.startsWith(label));
    assert.deepStrictEqual(ack.map((x) => x.incidentId), [`${label}-b`, `${label}-a`]);
    assert.strictEqual(s.list(1, { status: 'acknowledged' }).length, 1);
  });

  test(`Store (${label}): Laufprotokoll – neueste zuerst, keine doppelte runId, pruneRuns begrenzt`, () => {
    const s = makeStore();
    for (let i = 1; i <= 6; i++) s.insertRun({ runId: `${label}-run-${i}`, startedAt: `2026-12-31T12:0${i}:00.000Z`, sources: { sshd: { status: 'available' } }, scenarios: { 'SN-SSH-001': { status: 'active' } }, errors: [] });
    s.insertRun({ runId: `${label}-run-6`, startedAt: '2026-12-31T12:06:00.000Z' }); // Duplikat
    const runs = s.listRuns(100).filter((r) => r.runId.startsWith(`${label}-run-`));
    assert.strictEqual(runs.length, 6);
    assert.strictEqual(runs[0].runId, `${label}-run-6`);
    assert.deepStrictEqual(runs[0].sources, { sshd: { status: 'available' } });
    s.pruneRuns(2);
    const left = s.listRuns(100);
    assert.strictEqual(left.length, 2);
    assert.deepStrictEqual(left.map((r) => r.runId), [`${label}-run-6`, `${label}-run-5`]);
  });
}

storeContract('In-Memory', () => storeLib.memory());

if (sqliteAvailable) {
  let sqliteStore = null;
  storeContract('SQLite', () => sqliteStore || (sqliteStore = storeLib.create(db)));
}

let fileStore = null;
storeContract('Datei-Fallback', () => {
  if (!fileStore) {
    const fsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-sentinel-filestore-'));
    // Datei-Fallback in eigenem Ordner: frische db.js-Instanz mit eigenem DATA_DIR.
    const prev = process.env.SERVNIX_DATA_DIR;
    process.env.SERVNIX_DATA_DIR = fsDir;
    delete require.cache[require.resolve('../server/lib/db')];
    const freshDb = require('../server/lib/db');
    process.env.SERVNIX_DATA_DIR = prev;
    delete require.cache[require.resolve('../server/lib/db')];
    require('../server/lib/db'); // urspruengliche Instanz fuer andere Tests wiederherstellen
    const fileApi = freshDb._openFileStore();
    fileStore = storeLib.create({ get: () => fileApi });
  }
  return fileStore;
});

test('Store: schreibt ausschliesslich in Sentinel-Tabellen (events/incidents/actions unberuehrt)', { skip: !sqliteAvailable }, () => {
  const raw = db.get()._raw;
  const count = (t) => raw.prepare(`SELECT count(*) AS n FROM ${t}`).get().n;
  const before = { events: count('events'), incidents: count('incidents'), actions: count('actions'), baseline: count('baseline') };
  const s = storeLib.create(db);
  s.upsert(inc('198.51.100.200'));
  s.insertRun({ runId: 'isolation-run', startedAt: '2026-12-31T13:00:00.000Z' });
  const after = { events: count('events'), incidents: count('incidents'), actions: count('actions'), baseline: count('baseline') };
  assert.deepStrictEqual(after, before);
});
