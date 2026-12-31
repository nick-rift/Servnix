'use strict';

/**
 * ai/copilotSchedule.js – geplante, ausschliesslich lesende Copilot-Analysen
 * im Agenten. STANDARD: AUS.
 *
 * Ein Lauf sendet nur dann ueberhaupt eine Anfrage, wenn ALLES zutrifft:
 *   1. AI_ENABLED=true ausdruecklich in der Server-Umgebung des Agenten
 *      (ein im Dashboard gesetztes "enabled" allein reicht fuer den Zeitplan nicht)
 *   2. KI in der Konfiguration aktiviert, kein AI_FORCE_DISABLED
 *   3. Schalter "Geplante Analysen" (scheduledAnalysis) im Dashboard/CLI an
 *   4. aktiver Provider mit erfolgreich getestetem Modell (sonst rules-only)
 *   5. das Analyse-Intervall (analysisIntervalMinutes) ist abgelaufen
 *   6. es gibt mindestens einen NEUEN relevanten Incident: offen, Schwere >=
 *      AI_COPILOT_MIN_SEVERITY (Standard medium) und noch nicht in genau dieser
 *      Revision analysiert (Deduplizierung)
 * Pro Lauf hoechstens AI_COPILOT_MAX_PER_RUN Incidents (Standard 3, max. 10),
 * je Incident eine Anfrage ueber den normalen Copilot-Weg (zusammengefasst,
 * bereinigt, Rate-/Token-/Kostenlimits des Gateways). Greift ein Limit, endet
 * der Lauf sofort. Keine Aktionen, keine Firewall – nur gespeicherte Analysen.
 * Fehler werden protokolliert (Codes) und stoppen den Agenten nie.
 */

const configStore = require('./configStore');
const stateStore = require('./stateStore');
const aiStatus = require('./aiStatus');
const copilotJob = require('./copilotJob');

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const LIMIT_REASONS = new Set(['rate-limit', 'cost-limit', 'cost-unknown', 'daily-token-limit', 'rate-limited-by-provider']);
const TICK_MS = 60 * 1000;

function minSeverity(env) {
  const v = String(env.AI_COPILOT_MIN_SEVERITY || 'medium').toLowerCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, v) ? v : 'medium';
}
function maxPerRun(env) {
  const n = Number(env.AI_COPILOT_MAX_PER_RUN);
  return Number.isFinite(n) ? Math.min(10, Math.max(1, Math.trunc(n))) : 3;
}

/** Darf der Zeitplan laufen? -> { ok, reason } (ohne jede Anfrage) */
function gate(env) {
  if (String(env.AI_ENABLED || '').toLowerCase() !== 'true') return { ok: false, reason: 'env-not-enabled' };
  const cfg = configStore.load({ env });
  if (cfg.forceDisabled) return { ok: false, reason: 'force-disabled' };
  if (!cfg.enabled) return { ok: false, reason: 'disabled' };
  if (!cfg.scheduledAnalysis) return { ok: false, reason: 'schedule-disabled' };
  const st = aiStatus.compute({ env });
  if (st.mode !== 'ai') return { ok: false, reason: `rules-only:${(st.reasons && st.reasons[0]) || 'unavailable'}`, cfg };
  return { ok: true, cfg };
}

/** Kandidaten: offen, relevant, neue Revision. */
function candidates(db, env) {
  const min = SEVERITY_RANK[minSeverity(env)];
  const open = db.sentinelListIncidents(200, { status: 'open' }) || [];
  const relevant = open.filter((i) => (SEVERITY_RANK[i.severity] ?? 0) >= min && Array.isArray(i.evidence) && i.evidence.length > 0);
  const fresh = []; let duplicates = 0;
  for (const i of relevant) {
    const last = db.latestCopilotAnalysis(i.incidentId);
    if (last && last.result && last.result.incidentRevision === copilotJob.revisionOf(i)) { duplicates++; continue; }
    fresh.push(i);
  }
  // Schwerste zuerst, dann neueste
  fresh.sort((a, b) => (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) || String(b.updatedAt).localeCompare(String(a.updatedAt)));
  return { fresh, duplicates, relevant: relevant.length };
}

/**
 * Ein Lauf. Wirft nie.
 * -> { outcome: 'skipped'|'idle'|'done'|'stopped'|'error', reason, analyzed, skippedDuplicates, candidates }
 */
async function runOnce({ env = process.env, deps = {}, now = Date.now(), store, lastRunAt = null, force = false } = {}) {
  const result = { outcome: 'skipped', reason: null, analyzed: 0, skippedDuplicates: 0, candidates: 0 };
  try {
    const g = gate(env);
    if (!g.ok) return { ...result, reason: g.reason };
    const intervalMs = g.cfg.analysisIntervalMinutes * 60 * 1000;
    if (!force && lastRunAt && now - Date.parse(lastRunAt) < intervalMs) return { ...result, reason: 'not-due' };
    const db = store || require('../db').get();
    const c = candidates(db, env);
    result.skippedDuplicates = c.duplicates;
    result.candidates = c.fresh.length;
    if (!c.fresh.length) return { ...result, outcome: 'idle', reason: c.relevant ? 'no-new-incident' : 'no-relevant-incident' };
    for (const inc of c.fresh.slice(0, maxPerRun(env))) {
      const r = await copilotJob.analyzeAndStore(inc.incidentId, { env, deps, now, store: db, trigger: 'schedule' });
      if (r.analysisId) result.analyzed++;
      if (r.source === 'rules-only' && LIMIT_REASONS.has(r.reason)) return { ...result, outcome: 'stopped', reason: r.reason };
      if (r.source === 'rules-only' && r.reason && !['no-evidence', 'unknown-evidence', 'schema-mismatch', 'invalid-response'].includes(r.reason)) {
        return { ...result, outcome: 'stopped', reason: r.reason }; // z. B. Provider weg/ungetestet: nicht weiter anfragen
      }
    }
    return { ...result, outcome: 'done' };
  } catch (e) {
    return { ...result, outcome: 'error', reason: String((e && e.code) || 'internal-error').replace(/[^a-z0-9:._-]/gi, '').slice(0, 60) };
  }
}

/** Dauerbetrieb im Agenten: prueft jede Minute, ob ein Lauf faellig ist. */
function start({ env = process.env, deps, log = console.log, timers = { setInterval, clearInterval }, tickMs = TICK_MS } = {}) {
  let busy = false;
  let lastRunAt = null;
  let lastKey = null; // Status nur bei Aenderung schreiben (keine Schreiblast pro Minute)
  const tick = async () => {
    if (busy) return;
    busy = true;
    try {
      const now = Date.now();
      const r = await runOnce({ env, deps, now, lastRunAt });
      if (r.outcome !== 'skipped' || r.reason !== 'not-due') {
        if (r.outcome !== 'skipped') lastRunAt = new Date(now).toISOString();
        let next = null;
        try { const cfg = configStore.load({ env }); next = lastRunAt ? new Date(Date.parse(lastRunAt) + cfg.analysisIntervalMinutes * 60000).toISOString() : null; } catch { next = null; }
        const key = `${r.outcome}|${r.reason}|${r.analyzed}|${lastRunAt}`;
        if (key !== lastKey) {
          lastKey = key;
          try { stateStore.recordSchedule({ ...r, lastRunAt, nextRunAt: next }, { env }); } catch { /* egal */ }
        }
        if (r.outcome === 'done' || r.outcome === 'stopped' || r.outcome === 'error') log(`[copilot-schedule] ${r.outcome} ${r.reason || ''} analysiert=${r.analyzed}`.trim());
      }
    } catch (e) {
      log(`[copilot-schedule] Fehler: ${(e && e.code) || 'error'}`);
    } finally { busy = false; }
  };
  const t = timers.setInterval(tick, tickMs);
  if (t && t.unref) t.unref();
  return { stop() { timers.clearInterval(t); }, tick };
}

module.exports = { runOnce, start, gate, candidates, minSeverity, maxPerRun, SEVERITY_RANK };
