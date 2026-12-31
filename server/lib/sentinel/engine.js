'use strict';

/**
 * sentinel/engine.js - wertet den Scenario-Katalog ueber normalisierte Events
 * und Live-Zustaende aus und erzeugt Detections.
 *
 * Rein bis auf den uebergebenen Laufzeitzustand (state.synHistory): gleiche
 * Eingabe -> gleiche Ausgabe. Keine Aktionen, keine I/O.
 *
 * Detection:
 *   { scenarioId, dedupKey, entityType, entityKey, affectedService, severity,
 *     confidence, confidenceBreakdown, count, threshold, windowSec, firstAt,
 *     lastAt, evidence, details, sources, allowlisted, privateSource }
 */

const { SCENARIOS, resolveParams, statusOf } = require('./scenarios');
const { score, severityFor } = require('./confidence');
const { isPrivateIp } = require('./eventModel');

const SYN_HISTORY_MAX = 60;
const SYN_HISTORY_SEC = 3600;

/** Lookback je Log-Quelle = groesstes Fenster der Scenarios, die sie nutzen (+1 min). */
function lookbackMinutes(env = {}) {
  const out = {};
  for (const sc of SCENARIOS) {
    const { windowSec } = resolveParams(sc, env);
    for (const src of sc.evidenceSource) out[src] = Math.max(out[src] || 0, Math.ceil(windowSec / 60) + 1);
  }
  return out;
}

/** Alle von Scenarios benoetigten Quellen. */
function requiredSources() {
  return [...new Set(SCENARIOS.flatMap((s) => s.evidenceSource))];
}

/** SYN_RECV-Verlauf aus der aktuellen Stichprobe fortschreiben (fuer SN-NET-001). */
function recordSynSample(state, sources, now) {
  if (!state) return;
  state.synHistory = (state.synHistory || []).filter((h) => h.at >= now - SYN_HISTORY_SEC * 1000 && h.at <= now);
  const c = sources.connections;
  if (c && c.status === 'available' && c.snapshot && !c.cached) {
    const last = state.synHistory[state.synHistory.length - 1];
    if (!last || last.at !== c.snapshot.at) state.synHistory.push({ at: c.snapshot.at || now, synRecv: c.snapshot.synRecv || 0, total: c.snapshot.total || 0 });
  }
  if (state.synHistory.length > SYN_HISTORY_MAX) state.synHistory = state.synHistory.slice(-SYN_HISTORY_MAX);
}

function qualityFor(scenario, sources, parsedQuality) {
  let q = 1;
  for (const id of scenario.evidenceSource) {
    const pq = parsedQuality && parsedQuality[id];
    const sq = sources[id] ? sources[id].quality : 1;
    q = Math.min(q, Number.isFinite(pq) ? pq : Number.isFinite(sq) ? sq : 1);
  }
  return q;
}

/**
 * @param {object} p
 *   sources        Ergebnis von sources.collect()
 *   parsed         Ergebnis von parsers.parseAll() ({ events, quality })
 *   env, now, state
 *   isAllowlisted  (ip) => boolean
 * @returns {{ detections: object[], scenarioStatus: object }}
 */
function evaluate({ sources = {}, parsed = { events: [], quality: {} }, env = {}, now = Date.now(), state = {}, isAllowlisted = () => false } = {}) {
  recordSynSample(state, sources, now);
  const snapshots = {};
  for (const [id, s] of Object.entries(sources)) {
    if (s && s.status === 'available' && s.kind === 'snapshot' && s.snapshot) snapshots[id] = s.snapshot;
  }
  const input = { events: parsed.events || [], snapshots, state, now, env };
  const detections = [];
  const scenarioStatus = {};

  for (const sc of SCENARIOS) {
    const st = statusOf(sc, sources);
    if (st.status !== 'active') { scenarioStatus[sc.id] = { status: st.status, reason: st.reason || null, findings: 0 }; continue; }
    const params = resolveParams(sc, env);
    let findings;
    try {
      findings = sc.evaluate(input, params) || [];
    } catch (err) {
      scenarioStatus[sc.id] = { status: 'error', reason: `Auswertung fehlgeschlagen: ${err && err.message ? err.message : err}`, findings: 0 };
      continue;
    }
    const quality = qualityFor(sc, sources, parsed.quality);
    const mode = sc.strengthMode || 'threshold';
    for (const f of findings) {
      const conf = score({ baseConfidence: sc.baseConfidence, count: f.count, threshold: params.threshold, mode, sourceQuality: quality });
      const severity = severityFor({ severity: f.severityHint || sc.severity, maxSeverity: sc.maxSeverity, count: f.count, threshold: params.threshold, mode });
      const ip = f.entityType === 'sourceIp' || f.entityType === 'destinationIp' ? f.entityKey : null;
      detections.push({
        scenarioId: sc.id,
        dedupKey: `${sc.id}|${f.entityKey}`,
        entityType: f.entityType,
        entityKey: String(f.entityKey),
        affectedService: sc.affectedService,
        severity,
        confidence: conf.value,
        confidenceBreakdown: conf.breakdown,
        count: f.count,
        threshold: params.threshold,
        windowSec: params.windowSec,
        firstAt: f.firstAt,
        lastAt: f.lastAt,
        evidence: (f.evidence || []).slice(0, 10),
        details: f.details || {},
        sources: sc.evidenceSource.map((id) => ({ id, status: sources[id] ? sources[id].status : 'unavailable', origin: sources[id] ? sources[id].origin : null })),
        allowlisted: ip ? Boolean(isAllowlisted(ip)) : false,
        privateSource: ip ? isPrivateIp(ip) : false,
      });
    }
    scenarioStatus[sc.id] = { status: 'active', reason: null, findings: findings.length, note: st.note || null };
  }
  return { detections, scenarioStatus };
}

module.exports = { evaluate, lookbackMinutes, requiredSources, recordSynSample };
