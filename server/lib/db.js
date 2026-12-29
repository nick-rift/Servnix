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

const DATA_DIR = path.join(__dirname, '..', 'data');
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
];

/* =========================================================================
   SQLite-Backend (bevorzugt)
   ========================================================================= */
function openSqlite() {
  const db = new sqlite.DatabaseSync(DB_FILE);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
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
    migrations: MIGRATIONS.length,
    _raw: db,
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
