'use strict';

/**
 * db.js - echte lokale Persistenz fuer Servnix.
 *
 * Nutzt das in Node 22+ eingebaute `node:sqlite` (keine nativen Abhaengigkeiten).
 * Ist es nicht verfuegbar, faellt die Schicht auf einen datei-basierten Store
 * mit identischer Schnittstelle zurueck - es wird nie etwas vorgetaeuscht und
 * die App laeuft auf aelteren Node-Versionen trotzdem.
 *
 * Migrationen laufen beim Start idempotent (Tabelle schema_migrations).
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = require('./dataDir').resolveDataDir();
const DB_FILE = path.join(DATA_DIR, 'servnix.db');

/**
 * SQLite legt servnix.db, -wal und -shm immer mit 0644 an (umask kann nur Bits
 * entfernen). Im gemeinsamen Datenordner (setgid, Agent root + Dashboard-Benutzer)
 * muessen sie gruppenschreibbar sein, sonst scheitern Schreibzugriffe des Prozesses,
 * der die DB nicht angelegt hat; ausserhalb davon reicht 0600. Nie weltlesbar.
 */
function fixDbPermissions() {
  let shared = false;
  try { shared = (fs.statSync(DATA_DIR).mode & 0o2000) !== 0; } catch { return; }
  const mode = shared ? 0o660 : 0o600;
  const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
  for (const f of [DB_FILE, `${DB_FILE}-wal`, `${DB_FILE}-shm`]) {
    try {
      const st = fs.statSync(f);
      if ((st.mode & 0o777) !== mode && (uid === 0 || st.uid === uid)) fs.chmodSync(f, mode);
    } catch { /* Datei (noch) nicht vorhanden oder nicht unsere */ }
  }
}

let sqlite = null;
try {
  // eslint-disable-next-line global-require
  sqlite = require('node:sqlite');
} catch {
  sqlite = null;
}

/* =========================================================================
   Read-only-Modus (z. B. lesender Sentinel-CLI-Lauf)
   -------------------------------------------------------------------------
   Aktiv, wenn SERVNIX_DB_READONLY=1 VOR dem ersten require gesetzt ist oder
   setReadOnly(true) VOR dem ersten get() aufgerufen wird. Dann gilt:
     - kein Anlegen von Datenordner oder Datenbankdatei,
     - SQLite oeffnet nur eine private Kopie (Snapshot) ausserhalb des
       Datenordners: dort entsteht keine Datei (auch kein -wal/-shm) und keine
       Datei aendert Inhalt, Groesse oder Aenderungszeit,
     - keine Migrationen, keine Pragma-Umschaltung (WAL), kein Schreiben,
     - Lesezugriffe auf fehlende Tabellen/Datenbank liefern ehrlich "leer",
     - Schreibmethoden werfen sofort einen ReadOnlyError.
   Der normale Modus bleibt unveraendert (Ordner anlegen, migrieren).
   ========================================================================= */
let readOnly = /^(1|true|yes)$/i.test(String(process.env.SERVNIX_DB_READONLY || ''));

class ReadOnlyError extends Error {
  constructor(method) {
    super(`Datenbank ist nur lesend geoeffnet (Read-only-Modus): ${method} ist nicht erlaubt`);
    this.code = 'SERVNIX_DB_READONLY';
  }
}

if (!readOnly) fs.mkdirSync(DATA_DIR, { recursive: true });

/* =========================================================================
   Migrationen - jede Migration ist eine Funktion (db) => void.
   Reihenfolge = Array-Index + 1. Niemals bestehende Migrationen aendern,
   immer nur neue anhaengen.
   ========================================================================= */
const MIGRATIONS = [
  function m001_init(run) {
    run(`CREATE TABLE IF NOT EXISTS events (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      eventId TEXT UNIQUE NOT NULL,
      timestamp TEXT NOT NULL,
      serverId TEXT NOT NULL,
      source TEXT NOT NULL,
      type TEXT,
      severity TEXT NOT NULL,
      confidence REAL NOT NULL,
      evidence TEXT,
      affectedService TEXT,
      affectedProcess TEXT,
      sourceIp TEXT,
      destinationIp TEXT,
      recommendedActions TEXT,
      prevHash TEXT,
      hash TEXT NOT NULL
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp)`);
    run(`CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)`);
  },
  function m002_baseline(run) {
    run(`CREATE TABLE IF NOT EXISTS baseline (
      category TEXT PRIMARY KEY,
      items TEXT NOT NULL,
      capturedAt TEXT NOT NULL
    )`);
  },
  function m003_actions(run) {
    run(`CREATE TABLE IF NOT EXISTS actions (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      actionId TEXT UNIQUE NOT NULL,
      timestamp TEXT NOT NULL,
      kind TEXT NOT NULL,
      target TEXT,
      mode TEXT,
      dryRun INTEGER DEFAULT 0,
      applied INTEGER DEFAULT 0,
      rolledBack INTEGER DEFAULT 0,
      backup TEXT,
      expiresAt TEXT,
      detail TEXT
    )`);
  },
  function m004_incidents(run) {
    run(`CREATE TABLE IF NOT EXISTS incidents (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      incidentId TEXT UNIQUE NOT NULL,
      ruleKey TEXT NOT NULL,
      entityType TEXT,
      entityKey TEXT,
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL,
      windowStart TEXT,
      windowEnd TEXT,
      severity TEXT NOT NULL,
      confidence REAL NOT NULL,
      status TEXT NOT NULL,
      eventIds TEXT,
      evidence TEXT,
      reasoning TEXT,
      confidenceBreakdown TEXT
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)`);
    run(`CREATE INDEX IF NOT EXISTS idx_incidents_rule_entity ON incidents(ruleKey, entityKey)`);
  },
  // Servnix Sentinel (rules-only). Eigene Tabellen, damit die bestehende
  // incidents-Tabelle und der darauf beruhende Gesamtstatus unveraendert bleiben.
  function m005_sentinel(run) {
    run(`CREATE TABLE IF NOT EXISTS sentinel_incidents (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      incidentId TEXT UNIQUE NOT NULL,
      dedupKey TEXT NOT NULL,
      scenarioId TEXT NOT NULL,
      entityType TEXT,
      entityKey TEXT,
      affectedService TEXT,
      status TEXT NOT NULL,
      severity TEXT NOT NULL,
      confidence REAL NOT NULL,
      firstSeen TEXT NOT NULL,
      lastSeen TEXT NOT NULL,
      lastDetectedAt TEXT,
      detections INTEGER NOT NULL DEFAULT 1,
      lastCount INTEGER,
      peakCount INTEGER,
      threshold REAL,
      windowSec INTEGER,
      suppressed INTEGER NOT NULL DEFAULT 0,
      evidence TEXT,
      confidenceBreakdown TEXT,
      recommendation TEXT,
      details TEXT,
      sources TEXT,
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL,
      closedAt TEXT,
      reopenedFrom TEXT
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_sentinel_inc_key ON sentinel_incidents(dedupKey, status)`);
    run(`CREATE INDEX IF NOT EXISTS idx_sentinel_inc_status ON sentinel_incidents(status)`);
    run(`CREATE TABLE IF NOT EXISTS sentinel_runs (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      runId TEXT UNIQUE NOT NULL,
      startedAt TEXT NOT NULL,
      finishedAt TEXT,
      durationMs INTEGER,
      sources TEXT,
      scenarios TEXT,
      detections INTEGER,
      opened INTEGER,
      updated INTEGER,
      suppressed INTEGER,
      errors TEXT
    )`);
  },
  // Fehlgeschlagene Dashboard-Logins mit normalisierter Quell-IP. Bewusst eine
  // EIGENE Tabelle mit begrenzter Aufbewahrung (authFailures.js) - NICHT die
  // manipulationssichere Event-Kette, deren Eintraege nicht loeschbar sind.
  // Es werden nie Passwoerter, MFA-Codes oder unbekannte Benutzernamen gespeichert.
  function m006_auth_failures(run) {
    run(`CREATE TABLE IF NOT EXISTS auth_failures (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL,
      ip TEXT,
      ipVersion INTEGER,
      via TEXT NOT NULL,
      proxyIp TEXT,
      user TEXT,
      userKnown INTEGER NOT NULL DEFAULT 0,
      reason TEXT NOT NULL,
      mode TEXT NOT NULL
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_auth_failures_at ON auth_failures(at)`);
    run(`CREATE INDEX IF NOT EXISTS idx_auth_failures_ip ON auth_failures(ip)`);
  },
  // KI-Nutzung (Etappe 2): nur Metadaten je Anfrage fuer Rate-/Token-/Kosten-
  // limits. NIE Prompt, Antwort, Key oder Header. Begrenzte Aufbewahrung.
  function m007_ai_usage(run) {
    run(`CREATE TABLE IF NOT EXISTS ai_usage (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL,
      provider TEXT NOT NULL,
      model TEXT,
      purpose TEXT NOT NULL,
      inputTokens INTEGER NOT NULL DEFAULT 0,
      outputTokens INTEGER NOT NULL DEFAULT 0,
      costEstimate REAL NOT NULL DEFAULT 0,
      outcome TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 1,
      durationMs INTEGER
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_ai_usage_at ON ai_usage(at)`);
  },
  // Servnix Copilot (Etappe 3): Ergebnisse der lesenden Analyse je Incident.
  // Nur das validierte, bereinigte Ergebnis – nie Prompt, Rohantwort oder Key.
  // Begrenzte Aufbewahrung (AI_DATA_RETENTION_DAYS).
  function m008_copilot_analyses(run) {
    run(`CREATE TABLE IF NOT EXISTS copilot_analyses (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      analysisId TEXT NOT NULL UNIQUE,
      incidentId TEXT NOT NULL,
      at TEXT NOT NULL,
      status TEXT NOT NULL,
      source TEXT NOT NULL,
      provider TEXT,
      model TEXT,
      result TEXT NOT NULL
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_copilot_incident ON copilot_analyses(incidentId, at)`);
    run(`CREATE INDEX IF NOT EXISTS idx_copilot_at ON copilot_analyses(at)`);
  },
  // Etappe 4: Entscheidungen mit manueller Freigabe (Vorschau, Freigabe,
  // Backup, Healthcheck, Rollback). Nie Passwoerter, MFA-Codes, Session-IDs,
  // CSRF-Token oder API-Keys – nur Benutzername, Ziel und Ergebnis.
  function m009_decisions(run) {
    run(`CREATE TABLE IF NOT EXISTS decisions (
      rowid INTEGER PRIMARY KEY AUTOINCREMENT,
      decisionId TEXT NOT NULL UNIQUE,
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL,
      status TEXT NOT NULL,
      record TEXT NOT NULL
    )`);
    run(`CREATE INDEX IF NOT EXISTS idx_decisions_created ON decisions(createdAt)`);
  },
];

const SENTINEL_INCIDENT_JSON = ['evidence', 'confidenceBreakdown', 'recommendation', 'details', 'sources'];
const SENTINEL_INCIDENT_COLS = [
  'incidentId', 'dedupKey', 'scenarioId', 'entityType', 'entityKey', 'affectedService', 'status', 'severity',
  'confidence', 'firstSeen', 'lastSeen', 'lastDetectedAt', 'detections', 'lastCount', 'peakCount', 'threshold',
  'windowSec', 'suppressed', 'evidence', 'confidenceBreakdown', 'recommendation', 'details', 'sources',
  'createdAt', 'updatedAt', 'closedAt', 'reopenedFrom',
];

function sentinelIncidentToRow(inc) {
  return SENTINEL_INCIDENT_COLS.map((c) => {
    const v = inc[c];
    if (SENTINEL_INCIDENT_JSON.includes(c)) return JSON.stringify(v == null ? null : v);
    return v === undefined ? null : v;
  });
}

function rowToSentinelIncident(r) {
  if (!r) return null;
  const out = {};
  for (const c of SENTINEL_INCIDENT_COLS) out[c] = SENTINEL_INCIDENT_JSON.includes(c) ? safeParse(r[c], null) : r[c];
  return out;
}

function rowToCopilot(r) {
  let result = null;
  try { result = JSON.parse(r.result); } catch { result = null; }
  return { analysisId: r.analysisId, incidentId: r.incidentId, at: r.at, status: r.status, source: r.source, provider: r.provider, model: r.model, result };
}

function rowToAiUsage(r) {
  return { at: r.at, provider: r.provider, model: r.model, purpose: r.purpose, inputTokens: Number(r.inputTokens) || 0, outputTokens: Number(r.outputTokens) || 0, costEstimate: Number(r.costEstimate) || 0, outcome: r.outcome, attempts: Number(r.attempts) || 1, durationMs: r.durationMs == null ? null : Number(r.durationMs) };
}

function rowToAuthFailure(r) {
  return {
    at: r.at, ip: r.ip, ipVersion: r.ipVersion, via: r.via, proxyIp: r.proxyIp,
    user: r.user, userKnown: !!r.userKnown, reason: r.reason, mode: r.mode,
  };
}

function rowToSentinelRun(r) {
  if (!r) return null;
  return {
    runId: r.runId, startedAt: r.startedAt, finishedAt: r.finishedAt, durationMs: r.durationMs,
    sources: safeParse(r.sources, {}), scenarios: safeParse(r.scenarios, {}),
    detections: r.detections, opened: r.opened, updated: r.updated, suppressed: r.suppressed,
    errors: safeParse(r.errors, []),
  };
}

/* =========================================================================
   SQLite-Backend (bevorzugt)
   ========================================================================= */
/* -------------------------------------------------------------------------
   Read-only-Snapshot
   -------------------------------------------------------------------------
   SQLite oeffnet die Datenbank im Datenordner im Read-only-Modus NIE direkt:
   Selbst eine readOnly-Verbindung legt bei einer WAL-Datenbank ohne laufenden
   Agenten die Hilfsdateien -wal/-shm an und setzt Lese-Sperren. Stattdessen
   werden Datenbank und (falls vorhanden) WAL nur GELESEN und in einen privaten
   Temp-Ordner (0700, Dateien 0600) kopiert; dort wird die Kopie read-only
   geoeffnet und per quick_check geprueft. Im Datenordner entsteht damit keine
   Datei, und keine Datei aendert Inhalt, Groesse oder Aenderungszeit.
   Reihenfolge: zuerst WAL, dann Hauptdatei – faellt ein Checkpoint dazwischen,
   enthaelt die Hauptdatei bereits die Seiten, die das kopierte WAL nochmals
   (identisch) liefert. Ein dennoch inkonsistenter Snapshot wird verworfen und
   neu erstellt (max. SNAPSHOT_ATTEMPTS Versuche). Die Kopie wird beim Beenden
   des Prozesses geloescht.
   ------------------------------------------------------------------------- */
const SNAPSHOT_ATTEMPTS = 3;
const snapshotDirs = new Set();
let snapshotCleanupRegistered = false;

function removeSnapshotDir(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* egal */ }
  snapshotDirs.delete(dir);
}

function registerSnapshotCleanup() {
  if (snapshotCleanupRegistered) return;
  snapshotCleanupRegistered = true;
  const cleanup = () => {
    if (instance && instance._raw && instance.snapshot) { try { instance._raw.close(); } catch { /* egal */ } }
    for (const d of [...snapshotDirs]) removeSnapshotDir(d);
  };
  process.once('exit', cleanup);
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.once(sig, () => { cleanup(); process.exit(sig === 'SIGINT' ? 130 : 143); });
  }
}

function copyPrivate(src, dst) {
  fs.copyFileSync(src, dst);
  fs.chmodSync(dst, 0o600);
}

function openReadOnlySnapshot() {
  const tmpBase = require('os').tmpdir();
  let lastErr = null;
  for (let attempt = 1; attempt <= SNAPSHOT_ATTEMPTS; attempt++) {
    const dir = fs.mkdtempSync(path.join(tmpBase, 'servnix-ro-'));
    fs.chmodSync(dir, 0o700);
    snapshotDirs.add(dir);
    registerSnapshotCleanup();
    let db = null;
    try {
      const target = path.join(dir, 'snapshot.db');
      if (fs.existsSync(DB_FILE + '-wal')) copyPrivate(DB_FILE + '-wal', target + '-wal');
      copyPrivate(DB_FILE, target);
      db = new sqlite.DatabaseSync(target, { readOnly: true });
      const chk = db.prepare('PRAGMA quick_check').get();
      if (!chk || Object.values(chk)[0] !== 'ok') throw new Error('quick_check meldet einen inkonsistenten Snapshot');
      return { db, dir, attempt };
    } catch (e) {
      lastErr = e;
      if (db) { try { db.close(); } catch { /* egal */ } }
      removeSnapshotDir(dir);
    }
  }
  throw new Error(`Read-only-Snapshot der Datenbank nicht moeglich (${SNAPSHOT_ATTEMPTS} Versuche): ${lastErr && lastErr.message}`);
}

function openSqlite({ readOnly: ro = false } = {}) {
  // Read-only und keine Datenbank vorhanden: NICHTS anlegen, ehrlich leer.
  if (ro && !fs.existsSync(DB_FILE)) return readOnlyGuard({}, 'sqlite-readonly', { exists: false, schemaVersion: null });
  const snap = ro ? openReadOnlySnapshot() : null;
  const db = ro ? snap.db : new sqlite.DatabaseSync(DB_FILE);
  if (ro) {
    // Nur die private Kopie ist geoeffnet - im Datenordner haelt SQLite nichts offen.
  } else {
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA foreign_keys = ON');
    // WICHTIG: busy_timeout verhindert, dass ein synchroner Schreibzugriff bei
    // gleichzeitigem Zugriff (Dashboard + Guard auf derselben DB) den Event-Loop
    // unbegrenzt blockiert. Nach 5s gibt es stattdessen einen Fehler (abgefangen),
    // statt den Prozess - und damit z.B. den Guard-Heartbeat - haengen zu lassen.
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, appliedAt TEXT NOT NULL)`);
    fixDbPermissions();
    const applied = new Set(db.prepare('SELECT id FROM schema_migrations').all().map((r) => r.id));
    for (let i = 0; i < MIGRATIONS.length; i++) {
      const id = i + 1;
      if (applied.has(id)) continue;
      MIGRATIONS[i]((sql) => db.exec(sql));
      db.prepare('INSERT INTO schema_migrations (id, appliedAt) VALUES (?, ?)').run(id, new Date().toISOString());
    }
  }
  const api = {
    backend: 'sqlite',
    insertEvent(e) {
      db.prepare(
        `INSERT OR IGNORE INTO events
         (eventId,timestamp,serverId,source,type,severity,confidence,evidence,affectedService,affectedProcess,sourceIp,destinationIp,recommendedActions,prevHash,hash)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
      ).run(
        e.eventId, e.timestamp, e.serverId, e.source, e.type || null, e.severity, e.confidence,
        JSON.stringify(e.evidence || []), e.affectedService || null, e.affectedProcess || null,
        e.sourceIp || null, e.destinationIp || null, JSON.stringify(e.recommendedActions || []),
        e.prevHash || null, e.hash
      );
    },
    lastEventHash() {
      const r = db.prepare('SELECT hash FROM events ORDER BY rowid DESC LIMIT 1').get();
      return r ? r.hash : null;
    },
    listEvents(limit = 100, opts = {}) {
      let sql = 'SELECT * FROM events';
      const where = [];
      const params = [];
      if (opts.severity) { where.push('severity = ?'); params.push(opts.severity); }
      if (opts.source) { where.push('source = ?'); params.push(opts.source); }
      if (where.length) sql += ' WHERE ' + where.join(' AND ');
      sql += ' ORDER BY rowid DESC LIMIT ?';
      params.push(Math.min(Number(limit) || 100, 1000));
      return db.prepare(sql).all(...params).map(rowToEvent);
    },
    allEventsAsc() {
      return db.prepare('SELECT * FROM events ORDER BY rowid ASC').all().map(rowToEvent);
    },
    saveBaseline(category, items) {
      db.prepare('INSERT OR REPLACE INTO baseline (category, items, capturedAt) VALUES (?,?,?)')
        .run(category, JSON.stringify(items), new Date().toISOString());
    },
    getBaseline(category) {
      const r = db.prepare('SELECT items, capturedAt FROM baseline WHERE category = ?').get(category);
      return r ? { items: JSON.parse(r.items), capturedAt: r.capturedAt } : null;
    },
    allBaselines() {
      return db.prepare('SELECT category, capturedAt FROM baseline').all();
    },
    recordAction(a) {
      db.prepare(
        `INSERT OR IGNORE INTO actions (actionId,timestamp,kind,target,mode,dryRun,applied,rolledBack,backup,expiresAt,detail)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)`
      ).run(a.actionId, a.timestamp, a.kind, a.target || null, a.mode || null,
        a.dryRun ? 1 : 0, a.applied ? 1 : 0, a.rolledBack ? 1 : 0,
        a.backup ? JSON.stringify(a.backup) : null, a.expiresAt || null, a.detail || null);
    },
    getAction(actionId) {
      const r = db.prepare('SELECT * FROM actions WHERE actionId = ?').get(actionId);
      return r ? rowToAction(r) : null;
    },
    listActions(limit = 100) {
      return db.prepare('SELECT * FROM actions ORDER BY rowid DESC LIMIT ?').all(Math.min(Number(limit) || 100, 1000)).map(rowToAction);
    },
    setActionState(actionId, fields) {
      const sets = [];
      const params = [];
      for (const k of ['applied', 'rolledBack']) {
        if (k in fields) { sets.push(`${k} = ?`); params.push(fields[k] ? 1 : 0); }
      }
      if ('detail' in fields) { sets.push('detail = ?'); params.push(fields.detail); }
      if (!sets.length) return;
      params.push(actionId);
      db.prepare(`UPDATE actions SET ${sets.join(', ')} WHERE actionId = ?`).run(...params);
    },
    expiredActions(nowIso) {
      return db.prepare(
        "SELECT * FROM actions WHERE applied = 1 AND rolledBack = 0 AND expiresAt IS NOT NULL AND expiresAt <= ?"
      ).all(nowIso).map(rowToAction);
    },
    upsertIncident(inc) {
      db.prepare(
        `INSERT INTO incidents (incidentId,ruleKey,entityType,entityKey,createdAt,updatedAt,windowStart,windowEnd,severity,confidence,status,eventIds,evidence,reasoning,confidenceBreakdown)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
         ON CONFLICT(incidentId) DO UPDATE SET
           updatedAt=excluded.updatedAt, windowEnd=excluded.windowEnd, severity=excluded.severity,
           confidence=excluded.confidence, status=excluded.status, eventIds=excluded.eventIds,
           evidence=excluded.evidence, reasoning=excluded.reasoning, confidenceBreakdown=excluded.confidenceBreakdown`
      ).run(inc.incidentId, inc.ruleKey, inc.entityType, inc.entityKey, inc.createdAt, inc.updatedAt,
        inc.windowStart, inc.windowEnd, inc.severity, inc.confidence, inc.status,
        JSON.stringify(inc.eventIds || []), JSON.stringify(inc.evidence || []),
        inc.reasoning || '', JSON.stringify(inc.confidenceBreakdown || []));
    },
    getIncident(incidentId) {
      const r = db.prepare('SELECT * FROM incidents WHERE incidentId = ?').get(incidentId);
      return r ? rowToIncident(r) : null;
    },
    findOpenIncident(ruleKey, entityKey) {
      const r = db.prepare("SELECT * FROM incidents WHERE ruleKey=? AND entityKey=? AND status IN ('open','investigating') ORDER BY rowid DESC LIMIT 1").get(ruleKey, entityKey);
      return r ? rowToIncident(r) : null;
    },
    listIncidents(limit = 100, status) {
      let sql = 'SELECT * FROM incidents';
      const params = [];
      if (status) { sql += ' WHERE status = ?'; params.push(status); }
      sql += ' ORDER BY rowid DESC LIMIT ?';
      params.push(Math.min(Number(limit) || 100, 1000));
      return db.prepare(sql).all(...params).map(rowToIncident);
    },
    setIncidentStatus(incidentId, status) {
      db.prepare('UPDATE incidents SET status=?, updatedAt=? WHERE incidentId=?').run(status, new Date().toISOString(), incidentId);
    },
    // --- Servnix Sentinel ---
    sentinelUpsertIncident(inc) {
      const cols = SENTINEL_INCIDENT_COLS;
      const updates = cols.filter((c) => c !== 'incidentId').map((c) => `${c}=excluded.${c}`).join(', ');
      db.prepare(`INSERT INTO sentinel_incidents (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})
        ON CONFLICT(incidentId) DO UPDATE SET ${updates}`).run(...sentinelIncidentToRow(inc));
    },
    sentinelGetIncident(incidentId) {
      return rowToSentinelIncident(db.prepare('SELECT * FROM sentinel_incidents WHERE incidentId = ?').get(incidentId));
    },
    sentinelFindLatestByKey(dedupKey) {
      return rowToSentinelIncident(db.prepare('SELECT * FROM sentinel_incidents WHERE dedupKey = ? ORDER BY rowid DESC LIMIT 1').get(dedupKey));
    },
    sentinelListIncidents(limit = 100, opts = {}) {
      const where = [];
      const params = [];
      if (opts.status) { where.push('status = ?'); params.push(opts.status); }
      if (opts.scenarioId) { where.push('scenarioId = ?'); params.push(opts.scenarioId); }
      let sql = 'SELECT * FROM sentinel_incidents';
      if (where.length) sql += ' WHERE ' + where.join(' AND ');
      sql += ' ORDER BY updatedAt DESC, rowid DESC LIMIT ?';
      params.push(Math.min(Number(limit) || 100, 1000));
      return db.prepare(sql).all(...params).map(rowToSentinelIncident);
    },
    sentinelInsertRun(r) {
      db.prepare(`INSERT OR IGNORE INTO sentinel_runs (runId,startedAt,finishedAt,durationMs,sources,scenarios,detections,opened,updated,suppressed,errors)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(r.runId, r.startedAt, r.finishedAt || null, r.durationMs || 0,
        JSON.stringify(r.sources || {}), JSON.stringify(r.scenarios || {}), r.detections || 0, r.opened || 0,
        r.updated || 0, r.suppressed || 0, JSON.stringify(r.errors || []));
    },
    sentinelListRuns(limit = 20) {
      return db.prepare('SELECT * FROM sentinel_runs ORDER BY rowid DESC LIMIT ?').all(Math.min(Number(limit) || 20, 500)).map(rowToSentinelRun);
    },
    sentinelPruneRuns(keep = 500) {
      db.prepare('DELETE FROM sentinel_runs WHERE rowid NOT IN (SELECT rowid FROM sentinel_runs ORDER BY rowid DESC LIMIT ?)').run(Math.max(1, Number(keep) || 500));
    },
    // --- Fehlgeschlagene Dashboard-Logins (begrenzte Aufbewahrung) ---
    insertAuthFailure(r) {
      db.prepare('INSERT INTO auth_failures (at, ip, ipVersion, via, proxyIp, user, userKnown, reason, mode) VALUES (?,?,?,?,?,?,?,?,?)')
        .run(r.at, r.ip ?? null, r.ipVersion ?? null, r.via, r.proxyIp ?? null, r.user ?? null, r.userKnown ? 1 : 0, r.reason, r.mode);
    },
    listAuthFailures({ since = null, limit = 1000 } = {}) {
      const lim = Math.min(Math.max(1, Number(limit) || 1000), 10000);
      const rows = since
        ? db.prepare('SELECT * FROM auth_failures WHERE at >= ? ORDER BY at DESC, rowid DESC LIMIT ?').all(since, lim)
        : db.prepare('SELECT * FROM auth_failures ORDER BY at DESC, rowid DESC LIMIT ?').all(lim);
      return rows.map(rowToAuthFailure);
    },
    pruneAuthFailures({ before, keep }) {
      let deleted = 0;
      if (before) deleted += Number(db.prepare('DELETE FROM auth_failures WHERE at < ?').run(before).changes || 0);
      if (keep) {
        deleted += Number(db.prepare('DELETE FROM auth_failures WHERE rowid NOT IN (SELECT rowid FROM auth_failures ORDER BY at DESC, rowid DESC LIMIT ?)')
          .run(Math.max(1, Number(keep))).changes || 0);
      }
      return { deleted };
    },
    // --- KI-Nutzung (nur Metadaten) ---
    insertAiUsage(r) {
      db.prepare('INSERT INTO ai_usage (at, provider, model, purpose, inputTokens, outputTokens, costEstimate, outcome, attempts, durationMs) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .run(r.at, r.provider, r.model ?? null, r.purpose, r.inputTokens || 0, r.outputTokens || 0, r.costEstimate || 0, r.outcome, r.attempts || 1, r.durationMs ?? null);
    },
    listAiUsage({ since = null, limit = 5000 } = {}) {
      const lim = Math.min(Math.max(1, Number(limit) || 5000), 50000);
      const rows = since
        ? db.prepare('SELECT * FROM ai_usage WHERE at >= ? ORDER BY at DESC, rowid DESC LIMIT ?').all(since, lim)
        : db.prepare('SELECT * FROM ai_usage ORDER BY at DESC, rowid DESC LIMIT ?').all(lim);
      return rows.map(rowToAiUsage);
    },
    pruneAiUsage({ before }) {
      if (!before) return { deleted: 0 };
      return { deleted: Number(db.prepare('DELETE FROM ai_usage WHERE at < ?').run(before).changes || 0) };
    },
    // --- Servnix Copilot (nur validierte Ergebnisse) ---
    insertCopilotAnalysis(r) {
      db.prepare('INSERT INTO copilot_analyses (analysisId, incidentId, at, status, source, provider, model, result) VALUES (?,?,?,?,?,?,?,?)')
        .run(r.analysisId, r.incidentId, r.at, r.status, r.source, r.provider ?? null, r.model ?? null, JSON.stringify(r.result));
    },
    latestCopilotAnalysis(incidentId) {
      const row = db.prepare('SELECT * FROM copilot_analyses WHERE incidentId = ? ORDER BY at DESC, rowid DESC LIMIT 1').get(String(incidentId));
      return row ? rowToCopilot(row) : null;
    },
    listCopilotAnalyses({ limit = 50 } = {}) {
      return db.prepare('SELECT * FROM copilot_analyses ORDER BY at DESC, rowid DESC LIMIT ?').all(Math.min(Math.max(1, Number(limit) || 50), 500)).map(rowToCopilot);
    },
    pruneCopilotAnalyses({ before }) {
      if (!before) return { deleted: 0 };
      return { deleted: Number(db.prepare('DELETE FROM copilot_analyses WHERE at < ?').run(before).changes || 0) };
    },
    // --- Entscheidungen (Etappe 4) ---
    saveDecision(d) {
      db.prepare(`INSERT INTO decisions (decisionId, createdAt, updatedAt, status, record) VALUES (?,?,?,?,?)
        ON CONFLICT(decisionId) DO UPDATE SET updatedAt = excluded.updatedAt, status = excluded.status, record = excluded.record`)
        .run(d.decisionId, d.createdAt, d.updatedAt, d.status, JSON.stringify(d));
    },
    getDecision(decisionId) {
      const r = db.prepare('SELECT record FROM decisions WHERE decisionId = ?').get(String(decisionId));
      return r ? safeParse(r.record, null) : null;
    },
    listDecisions({ limit = 50 } = {}) {
      return db.prepare('SELECT record FROM decisions ORDER BY createdAt DESC, rowid DESC LIMIT ?')
        .all(Math.min(Math.max(1, Number(limit) || 50), 500)).map((r) => safeParse(r.record, null)).filter(Boolean);
    },
    migrations: MIGRATIONS.length,
    _raw: db,
  };
  if (!ro) return api;
  let schemaVersion = null;
  try { const r = db.prepare('SELECT MAX(id) AS v FROM schema_migrations').get(); schemaVersion = r && r.v != null ? Number(r.v) : null; } catch { schemaVersion = null; }
  const guarded = readOnlyGuard(api, 'sqlite-readonly', { exists: true, schemaVersion });
  guarded.snapshot = true;
  guarded.snapshotAt = new Date().toISOString();
  guarded.snapshotAttempts = snap.attempt;
  guarded.snapshotDir = snap.dir; // privater Temp-Ordner AUSSERHALB des Datenordners
  return guarded;
}

/* Lesende Methoden und ihr ehrlicher Leerwert (fehlende Tabelle/Datenbank). */
const READ_METHODS = {
  lastEventHash: null, listEvents: [], allEventsAsc: [],
  getBaseline: null, allBaselines: [],
  getAction: null, listActions: [], expiredActions: [],
  getIncident: null, findOpenIncident: null, listIncidents: [],
  sentinelGetIncident: null, sentinelFindLatestByKey: null, sentinelListIncidents: [], sentinelListRuns: [],
  listAuthFailures: [],
  listAiUsage: [],
  latestCopilotAnalysis: null, listCopilotAnalyses: [],
  getDecision: null, listDecisions: [],
};
const WRITE_METHODS = [
  'insertEvent', 'saveBaseline', 'recordAction', 'setActionState', 'upsertIncident', 'setIncidentStatus',
  'sentinelUpsertIncident', 'sentinelInsertRun', 'sentinelPruneRuns',
  'insertAuthFailure', 'pruneAuthFailures',
  'insertAiUsage', 'pruneAiUsage',
  'insertCopilotAnalysis', 'pruneCopilotAnalyses', 'saveDecision',
];

/**
 * Huelle fuer den Read-only-Modus: nur Lesen; fehlende Tabellen -> leer;
 * jede Schreibmethode wirft, bevor sie die Datenbank erreicht.
 */
function readOnlyGuard(api, backend, { exists, schemaVersion }) {
  const out = {
    backend, readOnly: true, exists: !!exists, schemaVersion: schemaVersion ?? null,
    migrations: MIGRATIONS.length, _raw: api._raw || null,
  };
  for (const [name, empty] of Object.entries(READ_METHODS)) {
    out[name] = (...args) => {
      if (typeof api[name] !== 'function') return empty === null ? null : [];
      try {
        return api[name](...args);
      } catch (e) {
        if (/no such table/i.test(String(e && e.message))) return empty === null ? null : [];
        throw e;
      }
    };
  }
  for (const name of WRITE_METHODS) out[name] = () => { throw new ReadOnlyError(name); };
  return out;
}

function rowToIncident(r) {
  return {
    incidentId: r.incidentId, ruleKey: r.ruleKey, entityType: r.entityType, entityKey: r.entityKey,
    createdAt: r.createdAt, updatedAt: r.updatedAt, windowStart: r.windowStart, windowEnd: r.windowEnd,
    severity: r.severity, confidence: r.confidence, status: r.status,
    eventIds: safeParse(r.eventIds, []), evidence: safeParse(r.evidence, []),
    reasoning: r.reasoning, confidenceBreakdown: safeParse(r.confidenceBreakdown, []),
  };
}

function rowToAction(r) {
  return {
    actionId: r.actionId, timestamp: r.timestamp, kind: r.kind, target: r.target, mode: r.mode,
    dryRun: !!r.dryRun, applied: !!r.applied, rolledBack: !!r.rolledBack,
    backup: safeParse(r.backup, null), expiresAt: r.expiresAt, detail: r.detail,
  };
}

function rowToEvent(r) {
  return {
    eventId: r.eventId, timestamp: r.timestamp, serverId: r.serverId, source: r.source,
    type: r.type, severity: r.severity, confidence: r.confidence,
    evidence: safeParse(r.evidence, []), affectedService: r.affectedService, affectedProcess: r.affectedProcess,
    sourceIp: r.sourceIp, destinationIp: r.destinationIp, recommendedActions: safeParse(r.recommendedActions, []),
    prevHash: r.prevHash, hash: r.hash,
  };
}
function safeParse(s, fb) { try { return JSON.parse(s); } catch { return fb; } }

/* =========================================================================
   Datei-Fallback (gleiche Schnittstelle), falls node:sqlite fehlt
   ========================================================================= */
function openFileStore() {
  const EVENTS = path.join(DATA_DIR, 'events.ndjson');
  const BASE = path.join(DATA_DIR, 'baseline.json');
  const ACTIONS = path.join(DATA_DIR, 'actions.ndjson');
  const readNdjson = (f) => {
    try { return fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; }
  };
  const readJson = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return {}; } };
  return {
    backend: 'file',
    insertEvent(e) { fs.appendFileSync(EVENTS, JSON.stringify(e) + '\n'); },
    lastEventHash() { const all = readNdjson(EVENTS); return all.length ? all[all.length - 1].hash : null; },
    listEvents(limit = 100, opts = {}) {
      let all = readNdjson(EVENTS);
      if (opts.severity) all = all.filter((e) => e.severity === opts.severity);
      if (opts.source) all = all.filter((e) => e.source === opts.source);
      return all.slice(-Math.min(Number(limit) || 100, 1000)).reverse();
    },
    allEventsAsc() { return readNdjson(EVENTS); },
    saveBaseline(category, items) {
      const b = readJson(BASE); b[category] = { items, capturedAt: new Date().toISOString() };
      fs.writeFileSync(BASE, JSON.stringify(b, null, 2));
    },
    getBaseline(category) { return readJson(BASE)[category] || null; },
    allBaselines() {
      const b = readJson(BASE);
      return Object.keys(b).map((category) => ({ category, capturedAt: b[category].capturedAt }));
    },
    recordAction(a) { fs.appendFileSync(ACTIONS, JSON.stringify(a) + '\n'); },
    getAction(actionId) {
      const all = readNdjson(ACTIONS).filter((a) => a.actionId === actionId);
      return all.length ? all[all.length - 1] : null; // letzter Stand gewinnt
    },
    listActions(limit = 100) {
      const byId = new Map();
      for (const a of readNdjson(ACTIONS)) byId.set(a.actionId, { ...(byId.get(a.actionId) || {}), ...a });
      return [...byId.values()].reverse().slice(0, Math.min(Number(limit) || 100, 1000));
    },
    setActionState(actionId, fields) {
      // Append-only: neuen Zustand als weiteren Satz schreiben (letzter gewinnt).
      const cur = this.getAction(actionId) || { actionId };
      fs.appendFileSync(ACTIONS, JSON.stringify({ ...cur, ...fields }) + '\n');
    },
    expiredActions(nowIso) {
      return this.listActions(1000).filter((a) => a.applied && !a.rolledBack && a.expiresAt && a.expiresAt <= nowIso);
    },
    _incidents() { return readJson(path.join(DATA_DIR, 'incidents.json')); },
    _saveIncidents(obj) { fs.writeFileSync(path.join(DATA_DIR, 'incidents.json'), JSON.stringify(obj, null, 2)); },
    upsertIncident(inc) { const all = this._incidents(); all[inc.incidentId] = inc; this._saveIncidents(all); },
    getIncident(incidentId) { return this._incidents()[incidentId] || null; },
    findOpenIncident(ruleKey, entityKey) {
      return Object.values(this._incidents())
        .filter((i) => i.ruleKey === ruleKey && i.entityKey === entityKey && ['open', 'investigating'].includes(i.status))
        .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))[0] || null;
    },
    listIncidents(limit = 100, status) {
      let all = Object.values(this._incidents());
      if (status) all = all.filter((i) => i.status === status);
      return all.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)).slice(0, Math.min(Number(limit) || 100, 1000));
    },
    setIncidentStatus(incidentId, status) {
      const all = this._incidents();
      if (all[incidentId]) { all[incidentId].status = status; all[incidentId].updatedAt = new Date().toISOString(); this._saveIncidents(all); }
    },
    // --- Servnix Sentinel (Datei-Fallback, gleiche Schnittstelle) ---
    _sentinel() {
      const s = readJson(path.join(DATA_DIR, 'sentinel.json'));
      return { incidents: s.incidents || [], runs: s.runs || [] };
    },
    _saveSentinel(s) { fs.writeFileSync(path.join(DATA_DIR, 'sentinel.json'), JSON.stringify(s)); },
    sentinelUpsertIncident(inc) {
      const s = this._sentinel();
      const clean = JSON.parse(JSON.stringify(inc));
      const i = s.incidents.findIndex((x) => x.incidentId === inc.incidentId);
      if (i >= 0) s.incidents[i] = clean; else s.incidents.push(clean);
      this._saveSentinel(s);
    },
    sentinelGetIncident(incidentId) { return this._sentinel().incidents.find((x) => x.incidentId === incidentId) || null; },
    sentinelFindLatestByKey(dedupKey) {
      const list = this._sentinel().incidents.filter((x) => x.dedupKey === dedupKey);
      return list.length ? list[list.length - 1] : null;
    },
    sentinelListIncidents(limit = 100, opts = {}) {
      let all = this._sentinel().incidents.map((x, i) => ({ x, i }));
      if (opts.status) all = all.filter(({ x }) => x.status === opts.status);
      if (opts.scenarioId) all = all.filter(({ x }) => x.scenarioId === opts.scenarioId);
      return all.sort((a, b) => (a.x.updatedAt < b.x.updatedAt ? 1 : a.x.updatedAt > b.x.updatedAt ? -1 : b.i - a.i))
        .slice(0, Math.min(Number(limit) || 100, 1000)).map(({ x }) => x);
    },
    sentinelInsertRun(r) {
      const s = this._sentinel();
      if (!s.runs.some((x) => x.runId === r.runId)) s.runs.push(JSON.parse(JSON.stringify(r)));
      this._saveSentinel(s);
    },
    sentinelListRuns(limit = 20) { return this._sentinel().runs.slice().reverse().slice(0, Math.min(Number(limit) || 20, 500)); },
    sentinelPruneRuns(keep = 500) {
      const s = this._sentinel();
      if (s.runs.length > keep) { s.runs = s.runs.slice(-Math.max(1, keep)); this._saveSentinel(s); }
    },
    // --- Fehlgeschlagene Dashboard-Logins (Datei-Fallback) ---
    _authFile() { return path.join(DATA_DIR, 'auth-failures.ndjson'); },
    insertAuthFailure(r) {
      const rec = { at: r.at, ip: r.ip ?? null, ipVersion: r.ipVersion ?? null, via: r.via, proxyIp: r.proxyIp ?? null, user: r.user ?? null, userKnown: !!r.userKnown, reason: r.reason, mode: r.mode };
      fs.appendFileSync(this._authFile(), JSON.stringify(rec) + '\n', { mode: 0o600 });
    },
    listAuthFailures({ since = null, limit = 1000 } = {}) {
      const lim = Math.min(Math.max(1, Number(limit) || 1000), 10000);
      return readNdjson(this._authFile()).filter((r) => !since || r.at >= since)
        .sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0)).slice(0, lim);
    },
    pruneAuthFailures({ before, keep }) {
      const all = readNdjson(this._authFile());
      let kept = all.filter((r) => !before || r.at >= before).sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
      if (keep && kept.length > keep) kept = kept.slice(-keep);
      const deleted = all.length - kept.length;
      if (deleted > 0) fs.writeFileSync(this._authFile(), kept.map((r) => JSON.stringify(r)).join('\n') + (kept.length ? '\n' : ''), { mode: 0o600 });
      return { deleted };
    },
    // --- KI-Nutzung (Datei-Fallback) ---
    _aiFile() { return path.join(DATA_DIR, 'ai-usage.ndjson'); },
    insertAiUsage(r) {
      const rec = { at: r.at, provider: r.provider, model: r.model ?? null, purpose: r.purpose, inputTokens: r.inputTokens || 0, outputTokens: r.outputTokens || 0, costEstimate: r.costEstimate || 0, outcome: r.outcome, attempts: r.attempts || 1, durationMs: r.durationMs ?? null };
      fs.appendFileSync(this._aiFile(), JSON.stringify(rec) + '\n', { mode: 0o600 });
    },
    listAiUsage({ since = null, limit = 5000 } = {}) {
      const lim = Math.min(Math.max(1, Number(limit) || 5000), 50000);
      return readNdjson(this._aiFile()).filter((r) => !since || r.at >= since)
        .sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0)).slice(0, lim);
    },
    // --- Servnix Copilot (Datei-Fallback) ---
    _copilotFile() { return path.join(DATA_DIR, 'copilot-analyses.ndjson'); },
    insertCopilotAnalysis(r) {
      fs.appendFileSync(this._copilotFile(), JSON.stringify({ analysisId: r.analysisId, incidentId: r.incidentId, at: r.at, status: r.status, source: r.source, provider: r.provider ?? null, model: r.model ?? null, result: r.result }) + '\n', { mode: 0o600 });
    },
    latestCopilotAnalysis(incidentId) {
      const rows = readNdjson(this._copilotFile()).filter((r) => r.incidentId === String(incidentId)).sort((a, b) => (a.at < b.at ? 1 : -1));
      return rows[0] || null;
    },
    listCopilotAnalyses({ limit = 50 } = {}) {
      return readNdjson(this._copilotFile()).sort((a, b) => (a.at < b.at ? 1 : -1)).slice(0, Math.min(Math.max(1, Number(limit) || 50), 500));
    },
    // --- Entscheidungen (Datei-Fallback, letzter Stand gewinnt) ---
    _decisionsFile() { return path.join(DATA_DIR, 'decisions.ndjson'); },
    saveDecision(d) { fs.appendFileSync(this._decisionsFile(), JSON.stringify(d) + '\n', { mode: 0o640 }); },
    _decisionMap() { const m = new Map(); for (const d of readNdjson(this._decisionsFile())) if (d && d.decisionId) m.set(d.decisionId, d); return m; },
    getDecision(decisionId) { return this._decisionMap().get(String(decisionId)) || null; },
    listDecisions({ limit = 50 } = {}) {
      return [...this._decisionMap().values()].sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)).slice(0, Math.min(Math.max(1, Number(limit) || 50), 500));
    },
    pruneCopilotAnalyses({ before }) {
      if (!before) return { deleted: 0 };
      const all = readNdjson(this._copilotFile());
      const kept = all.filter((r) => r.at >= before);
      if (kept.length !== all.length) fs.writeFileSync(this._copilotFile(), kept.map((r) => JSON.stringify(r)).join('\n') + (kept.length ? '\n' : ''), { mode: 0o600 });
      return { deleted: all.length - kept.length };
    },
    pruneAiUsage({ before }) {
      if (!before) return { deleted: 0 };
      const all = readNdjson(this._aiFile());
      const kept = all.filter((r) => r.at >= before);
      const deleted = all.length - kept.length;
      if (deleted > 0) fs.writeFileSync(this._aiFile(), kept.map((r) => JSON.stringify(r)).join('\n') + (kept.length ? '\n' : ''), { mode: 0o600 });
      return { deleted };
    },
    migrations: MIGRATIONS.length,
  };
}

let instance = null;
function get() {
  if (instance) return instance;
  if (readOnly) {
    instance = sqlite
      ? openSqlite({ readOnly: true })
      : readOnlyGuard(openFileStore(), 'file-readonly', { exists: fs.existsSync(DATA_DIR), schemaVersion: null });
  } else {
    instance = sqlite ? openSqlite() : openFileStore();
  }
  return instance;
}

/** Read-only-Modus festlegen - nur VOR dem ersten get() moeglich. */
function setReadOnly(value = true) {
  if (instance) throw new Error('db.setReadOnly() muss vor dem ersten db.get() aufgerufen werden');
  readOnly = !!value;
}
function isReadOnly() { return readOnly; }

module.exports = {
  get, DB_FILE, DATA_DIR, MIGRATIONS_COUNT: MIGRATIONS.length,
  setReadOnly, isReadOnly, ReadOnlyError,
  // nur fuer Tests: Datei-Fallback gezielt pruefen, ohne node:sqlite zu entfernen
  _openFileStore: openFileStore,
  _readOnlyGuard: readOnlyGuard,
  // nur fuer Tests: alte Datenbankstaende exakt nachbauen (Upgrade-Test)
  _migrations: Object.freeze(MIGRATIONS.slice()),
};
