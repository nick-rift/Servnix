'use strict';

/**
 * sentinel/index.js - Servnix Sentinel: der lokale, regelbasierte
 * Sicherheitskern (rules-only).
 *
 *   Collector -> Parser -> Detection Scenarios -> Incident -> Konfidenz -> Empfehlung
 *
 * Laeuft im Agenten (root, kann Logs lesen). Funktioniert vollstaendig ohne KI,
 * ohne API-Key und ohne Internet. Fuehrt NIE eine Aktion aus: Empfehlungen sind
 * reine Daten (auto:false). Schreibt nur in die eigenen Sentinel-Tabellen und
 * Audit-Events mit Praefix "sentinel-".
 */

const crypto = require('crypto');
const sources = require('./sources');
const parsers = require('./parsers');
const engine = require('./engine');
const safety = require('./safety');
const incidents = require('./incidents');
const scenarios = require('./scenarios');
const storeLib = require('./store');

const MODE = 'rules-only';
const RUNS_KEPT = 500;

// Laufzeitzustand im Agent-Prozess (Caches langsamer Quellen, SYN_RECV-Verlauf).
const runtime = { state: { cache: {}, synHistory: [], webHistory: [] }, running: false, lastRun: null };

function envInt(env, name, fallback) {
  const v = Number(env[name]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

function interval(env = process.env) {
  return Math.max(15, envInt(env, 'SENTINEL_INTERVAL_SECONDS', 60));
}

function enabled(env = process.env) {
  return String(env.SENTINEL_ENABLED || 'true').toLowerCase() !== 'false';
}

function sourceSummary(srcs, parsed) {
  const out = {};
  for (const [id, s] of Object.entries(srcs)) {
    const st = parsed.stats[id] || null;
    out[id] = {
      status: s.status,
      reason: s.reason || null,
      origin: s.origin || null,
      quality: parsed.quality[id] != null ? parsed.quality[id] : s.quality,
      cached: s.cached === true,
      lines: st ? st.lines : undefined,
      parsed: st ? st.parsed : undefined,
      skippedNoTimestamp: st ? st.skippedNoTimestamp : undefined,
      note: s.note || null,
      warnings: (s.warnings || []).slice(0, 5).map((w) => String(w).slice(0, 300)),
    };
  }
  return out;
}

/**
 * Ein Sentinel-Lauf.
 * @param {object} o
 *   now, env, deps (Quellen-Abhaengigkeiten), store, audit (ev)=>void,
 *   persist (default true), isAllowlisted, selfIps, state, newId
 */
async function runOnce(o = {}) {
  if (runtime.running && !o.state) return { skipped: true, reason: 'Vorheriger Lauf noch aktiv' };
  const own = !o.state;
  if (own) runtime.running = true;
  const t0 = Date.now();
  const now = o.now || Date.now();
  const env = o.env || process.env;
  const state = o.state || runtime.state;
  const persist = o.persist !== false;
  const errors = [];
  try {
    const deps = o.deps || sources.defaultDeps();
    const store = o.store || (persist ? storeLib.create() : storeLib.memory());
    const allowlistLib = o.isAllowlisted ? null : safeRequire('../allowlist');
    const isAllowlisted = o.isAllowlisted || ((ip) => { try { return allowlistLib ? allowlistLib.isAllowlisted(ip) : false; } catch { return false; } });
    const selfIps = o.selfIps || defaultSelfIps(env);
    const audit = o.audit || (persist ? defaultAudit() : () => {});

    const ctx = {
      now, env, deps, state,
      maxLines: envInt(env, 'SENTINEL_MAX_LINES_PER_SOURCE', 20000),
      lookbackMin: engine.lookbackMinutes(env),
    };
    const srcs = await sources.collect(engine.requiredSources(), ctx);
    const parsed = parsers.parseAll(srcs, now);
    const { detections, scenarioStatus } = engine.evaluate({ sources: srcs, parsed, env, now, state, isAllowlisted });

    for (const d of detections) d.recommendation = safety.recommend(d, scenarios.byId(d.scenarioId), { env, isAllowlisted, selfIps });

    const { ops } = incidents.reconcile({
      detections,
      findLatest: (k) => store.findLatest(k),
      cooldownOf: (id) => (scenarios.byId(id) || { cooldownSec: 1800 }).cooldownSec,
      now,
      newId: o.newId,
    });
    const counts = { opened: 0, updated: 0, suppressed: 0 };
    for (const op of ops) {
      try {
        store.upsert(op.incident);
        counts[op.op === 'open' ? 'opened' : op.op === 'update' ? 'updated' : 'suppressed']++;
        if (op.audit) {
          try { audit(op.audit); } catch (err) { errors.push(`Audit: ${err.message}`); }
        }
      } catch (err) {
        errors.push(`Speichern ${op.incident.dedupKey}: ${err.message}`);
      }
    }

    const run = {
      runId: (o.newId || crypto.randomUUID)(),
      mode: MODE,
      startedAt: new Date(now).toISOString(),
      finishedAt: new Date(now + (Date.now() - t0)).toISOString(),
      durationMs: Date.now() - t0,
      sources: sourceSummary(srcs, parsed),
      scenarios: scenarioStatus,
      detections: detections.length,
      ...counts,
      errors,
    };
    try { store.insertRun(run); store.pruneRuns(RUNS_KEPT); } catch (err) { run.errors.push(`Laufprotokoll: ${err.message}`); }
    if (own) runtime.lastRun = run;
    return { run, detections, ops: ops.map((op) => ({ op: op.op, incidentId: op.incident.incidentId, dedupKey: op.incident.dedupKey })) };
  } finally {
    if (own) runtime.running = false;
  }
}

function safeRequire(p) {
  try { return require(p); } catch { return null; }
}

function defaultSelfIps(env) {
  const ips = String(env.SERVER_PUBLIC_IP || env.PUBLIC_IP || '').split(',').map((s) => s.trim()).filter(Boolean);
  const pub = safeRequire('../publicIp');
  try { const c = pub && pub.current(); if (c) ips.push(c); } catch { /* egal */ }
  return ips;
}

function defaultAudit() {
  const events = require('../events');
  return (ev) => events.record(ev);
}

/* ------------------------------------------------------------ Lesesicht */

/**
 * Status fuer API/Dashboard (liest nur). Ehrlich: ohne Lauf kein "ok".
 */
function status({ store, env = process.env, now = Date.now() } = {}) {
  const st = store || storeLib.create();
  const last = (st.listRuns(1) || [])[0] || null;
  const open = st.list(1000, { status: 'open' }) || [];
  const ack = st.list(1000, { status: 'acknowledged' }) || [];
  const bySeverity = {};
  for (const i of [...open, ...ack]) bySeverity[i.severity] = (bySeverity[i.severity] || 0) + 1;
  const scen = last ? last.scenarios || {} : {};
  const scenarioCounts = {};
  for (const s of Object.values(scen)) scenarioCounts[s.status] = (scenarioCounts[s.status] || 0) + 1;
  const ageSec = last ? Math.round((now - Date.parse(last.finishedAt || last.startedAt)) / 1000) : null;
  const stale = last ? ageSec > interval(env) * 3 : null;
  return {
    mode: MODE,
    ai: { status: 'not_implemented', note: 'KI-Unterstuetzung ist fuer eine spaetere Etappe geplant. Der Sentinel arbeitet vollstaendig ohne KI, API-Key und Internet.' },
    enabled: enabled(env),
    intervalSeconds: interval(env),
    lastRun: last ? { runId: last.runId, at: last.finishedAt || last.startedAt, ageSec, durationMs: last.durationMs, detections: last.detections, opened: last.opened, updated: last.updated, suppressed: last.suppressed, errors: last.errors || [] } : null,
    stale,
    note: !last
      ? (enabled(env) ? 'Noch kein Sentinel-Lauf gespeichert. Der Sentinel laeuft im Servnix-Agenten (servnix-agent).' : 'Sentinel ist deaktiviert (SENTINEL_ENABLED=false).')
      : stale ? 'Letzter Lauf ist veraltet - laeuft der Agent?' : null,
    sources: last ? last.sources : {},
    scenarios: { total: scenarios.SCENARIOS.length, byStatus: scenarioCounts },
    incidents: {
      open: open.length,
      acknowledged: ack.length,
      active: [...open, ...ack].filter((i) => incidents.isActive(i, now)).length,
      bySeverity,
    },
    autoActions: false,
    recommendationsRequireApproval: true,
  };
}

function scenarioCatalog({ store, env = process.env } = {}) {
  const st = store || storeLib.create();
  const last = (st.listRuns(1) || [])[0] || null;
  const runtimeStatus = last ? last.scenarios || {} : {};
  return scenarios.SCENARIOS.map((s) => scenarios.describe(s, env, runtimeStatus[s.id] || null));
}

function withComputed(inc, now = Date.now()) {
  return inc ? { ...inc, active: incidents.isActive(inc, now) } : null;
}

/* ------------------------------------------------------------ Agent-Job */

const FIRST_RUN_DELAY_MS = 20 * 1000;

/**
 * Startet den periodischen Sentinel-Lauf im Agenten. Ein Fehler in einem Lauf
 * (synchron geworfen oder abgelehnte Promise) wird nur protokolliert - er kann
 * weder den Agenten noch spaetere Laeufe stoppen. Timer sind unref'd, damit
 * sie den Prozess nicht am Beenden hindern.
 * @returns {{ started: boolean, tick?: function, intervalSeconds?: number }}
 */
function startJob({ env = process.env, timers = { setTimeout, setInterval }, log = console, runner } = {}) {
  if (!enabled(env)) {
    log.log('🔎 Servnix Sentinel deaktiviert (SENTINEL_ENABLED=false)');
    return { started: false };
  }
  const run = runner || (() => runOnce());
  const tick = () => {
    try {
      return Promise.resolve(run()).catch((e) => { log.error('sentinel:', e && e.message ? e.message : e); });
    } catch (e) {
      log.error('sentinel:', e && e.message ? e.message : e);
      return Promise.resolve();
    }
  };
  const secs = interval(env);
  const first = timers.setTimeout(tick, FIRST_RUN_DELAY_MS);
  if (first && typeof first.unref === 'function') first.unref();
  const every = timers.setInterval(tick, secs * 1000);
  if (every && typeof every.unref === 'function') every.unref();
  log.log(`🔎 Servnix Sentinel aktiv (rules-only, alle ${secs}s, nur Empfehlungen)`);
  return { started: true, tick, intervalSeconds: secs };
}

module.exports = {
  runOnce, status, scenarioCatalog, withComputed, enabled, interval, startJob, MODE,
  FIRST_RUN_DELAY_MS,
  _runtime: runtime,
};
