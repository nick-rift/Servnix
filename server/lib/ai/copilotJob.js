'use strict';

/**
 * ai/copilotJob.js – Copilot-Auftrag im Agenten: Incident laden, lesend
 * analysieren (ai/copilot.js), validiertes Ergebnis speichern (m008).
 * Wird nur auf ausdruecklichen Admin-Auftrag ausgeloest (Dashboard ueber die
 * Uebergabe oder CLI) – es gibt keinen automatischen Lauf.
 * Gespeichert werden nur das bereinigte Ergebnis und Metadaten, nie Prompt,
 * Rohantwort oder Key. Aufbewahrung: AI_DATA_RETENTION_DAYS (Standard 30).
 */

const crypto = require('crypto');
const copilot = require('./copilot');
const configStore = require('./configStore');

const INCIDENT_ID_RE = /^[A-Za-z0-9_-]{1,100}$/;

function retentionDays(env = process.env) {
  const n = Number(env.AI_DATA_RETENTION_DAYS);
  return Number.isFinite(n) ? Math.min(365, Math.max(1, Math.trunc(n))) : 30;
}

/** -> { ok, status, reason, analysisId } (nur Codes) */
async function analyzeAndStore(incidentId, { env = process.env, deps = {}, now = Date.now(), store } = {}) {
  if (!INCIDENT_ID_RE.test(String(incidentId || ''))) return { ok: false, reason: 'invalid-incident-id' };
  const db = store || require('../db').get();
  const incident = db.sentinelGetIncident(String(incidentId));
  if (!incident) return { ok: false, reason: 'incident-not-found' };
  const result = await copilot.analyzeIncident(incident, { env, deps, now });
  const cfg = configStore.load({ env });
  const prov = cfg.activeProvider ? cfg.providers[cfg.activeProvider] : null;
  const analysisId = crypto.randomBytes(12).toString('hex');
  db.insertCopilotAnalysis({
    analysisId, incidentId: String(incidentId), at: result.analyzedAt, status: result.status, source: result.source,
    provider: result.source === 'ai' ? cfg.activeProvider : null, model: result.source === 'ai' && prov ? prov.model : null, result,
  });
  try { db.pruneCopilotAnalyses({ before: new Date(now - retentionDays(env) * 86400000).toISOString() }); } catch { /* egal */ }
  return { ok: result.status !== 'fallback', status: result.status, reason: result.reason, analysisId };
}

module.exports = { analyzeAndStore, retentionDays, INCIDENT_ID_RE };
