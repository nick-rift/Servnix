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

const DATA_DIR = process.env.SERVNIX_DATA_DIR || path.join(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'servnix.db');

let sqlite = null;
try {
  // eslint-disable-next-line global-require
  sqlite = require('node:sqlite');
} catch {
  sqlite = null;
}

fs.mkdirSync(DATA_DIR, { recursive: true });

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
];

/* =========================================================================
   SQLite-Backend (bevorzugt)
   ========================================================================= */
function openSqlite() {
  const db = new sqlite.DatabaseSync(DB_FILE);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  // WICHTIG: busy_timeout verhindert, dass ein synchroner Schreibzugriff bei
  // gleichzeitigem Zugriff (Dashboard + Guard auf derselben DB) den Event-Loop
  // unbegrenzt blockiert. Nach 5s gibt es stattdessen einen Fehler (abgefangen),
  // statt den Prozess - und damit z.B. den Guard-Heartbeat - haengen zu lassen.
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, appliedAt TEXT NOT NULL)`);
  const applied = new Set(db.prepare('SELECT id FROM schema_migrations').all().map((r) => r.id));
  const run = (sql, params) => (params ? db.prepare(sql).run(...params) : db.exec(sql));
  for (let i = 0; i < MIGRATIONS.length; i++) {
    const id = i + 1;
    if (applied.has(id)) continue;
    MIGRATIONS[i]((sql) => db.exec(sql));
    db.prepare('INSERT INTO schema_migrations (id, appliedAt) VALUES (?, ?)').run(id, new Date().toISOString());
  }
  return {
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
    migrations: MIGRATIONS.length,
    _raw: db,
  };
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
    migrations: MIGRATIONS.length,
  };
}

let instance = null;
function get() {
  if (instance) return instance;
  instance = sqlite ? openSqlite() : openFileStore();
  return instance;
}

module.exports = { get, DB_FILE, MIGRATIONS_COUNT: MIGRATIONS.length };
