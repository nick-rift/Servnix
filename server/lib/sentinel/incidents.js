'use strict';

/**
 * sentinel/incidents.js - Incident-Bildung, Deduplizierung, Cooldown, Triage.
 *
 * Regeln:
 *   - Dedup-Schluessel = scenarioId|entityKey. Pro Schluessel hoechstens EIN
 *     offener Incident (open/acknowledged). Weitere Laeufe aktualisieren ihn.
 *   - Gleitendes Fenster ohne Doppelzaehlung: lastCount ist der Zaehler im
 *     aktuellen Fenster; peakCount das Maximum. Es gibt keinen kumulativen
 *     Zeilen-Zaehler, der dieselbe Logzeile mehrfach zaehlt.
 *   - Cooldown: nach resolved/false_positive oeffnet derselbe Schluessel erst
 *     nach cooldownSec einen neuen Incident; Treffer im Cooldown werden als
 *     "suppressed" mitgezaehlt (ehrlich sichtbar, nicht verschluckt).
 *   - Der Schweregrad eines offenen Incidents wird nie automatisch gesenkt.
 *   - Nichts wird automatisch "geloest". "aktiv" wird beim Lesen berechnet.
 *   - Audit-Events nur beim Oeffnen und bei Eskalation (keine Audit-Flut),
 *     ausschliesslich mit Praefix "sentinel-" und ohne rohe Logzeilen.
 *
 * reconcile() ist rein: es liefert Operationen, die der Store ausfuehrt.
 */

const crypto = require('crypto');
const { compareSeverity } = require('./confidence');

const OPEN_STATES = Object.freeze(['open', 'acknowledged']);
const CLOSED_STATES = Object.freeze(['resolved', 'false_positive']);
const STATUSES = Object.freeze([...OPEN_STATES, ...CLOSED_STATES]);
const TRANSITIONS = Object.freeze({
  open: ['acknowledged', 'resolved', 'false_positive'],
  acknowledged: ['open', 'resolved', 'false_positive'],
  resolved: ['open'],
  false_positive: ['open'],
});

/** Alle Audit-Typen des Sentinel. Keiner davon ist ein Korrelations-Signal. */
const AUDIT_TYPES = Object.freeze(['sentinel-incident-opened', 'sentinel-incident-escalated', 'sentinel-incident-status']);

const iso = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString() : null);

function maxSeverity(a, b) {
  return compareSeverity(a, b) >= 0 ? a : b;
}

function summary(inc) {
  return `${inc.scenarioId} ${inc.entityType}=${inc.entityKey}: ${inc.lastCount} Treffer (Schwelle ${inc.threshold}), Konfidenz ${inc.confidence}`;
}

function auditFor(type, inc, extra = []) {
  return {
    source: 'sentinel',
    type,
    severity: inc.severity,
    confidence: inc.confidence,
    sourceIp: inc.entityType === 'sourceIp' ? inc.entityKey : null,
    affectedService: inc.affectedService || null,
    evidence: [summary(inc), `incident=${inc.incidentId}`, ...extra],
    recommendedActions: inc.recommendation && inc.recommendation.actionKind ? [`recommend:${inc.recommendation.actionKind}`] : [],
  };
}

/**
 * @param {object} p
 *   detections      Ergebnis der Engine (mit .recommendation)
 *   findLatest      (dedupKey) => juengster Incident (beliebiger Status) | null
 *   cooldownOf      (scenarioId) => Sekunden
 *   now             ms
 *   newId           () => string   (injizierbar fuer Tests)
 * @returns {{ ops: Array<{op:'open'|'update'|'suppress', incident:object, audit:object|null}> }}
 */
function reconcile({ detections = [], findLatest, cooldownOf = () => 1800, now = Date.now(), newId = () => crypto.randomUUID() } = {}) {
  const ops = [];
  for (const d of detections) {
    const existing = findLatest ? findLatest(d.dedupKey) : null;
    const nowIso = iso(now);

    if (existing && OPEN_STATES.includes(existing.status)) {
      const severity = maxSeverity(existing.severity, d.severity);
      const escalated = compareSeverity(severity, existing.severity) > 0;
      const inc = {
        ...existing,
        severity,
        confidence: d.confidence,
        confidenceBreakdown: d.confidenceBreakdown,
        lastSeen: iso(Math.max(Date.parse(existing.lastSeen) || 0, d.lastAt || now)),
        lastDetectedAt: nowIso,
        detections: (existing.detections || 1) + 1,
        lastCount: d.count,
        peakCount: Math.max(existing.peakCount || 0, d.count),
        threshold: d.threshold,
        windowSec: d.windowSec,
        evidence: d.evidence,
        details: d.details,
        recommendation: d.recommendation,
        sources: d.sources,
        updatedAt: nowIso,
      };
      ops.push({ op: 'update', incident: inc, audit: escalated ? auditFor('sentinel-incident-escalated', inc, [`severity ${existing.severity} -> ${severity}`]) : null });
      continue;
    }

    if (existing && CLOSED_STATES.includes(existing.status)) {
      const closedAt = Date.parse(existing.closedAt || existing.updatedAt);
      const cooldownMs = cooldownOf(d.scenarioId) * 1000;
      if (Number.isFinite(closedAt) && now - closedAt < cooldownMs) {
        ops.push({ op: 'suppress', incident: { ...existing, suppressed: (existing.suppressed || 0) + 1, updatedAt: nowIso }, audit: null });
        continue;
      }
    }

    const inc = {
      incidentId: newId(),
      dedupKey: d.dedupKey,
      scenarioId: d.scenarioId,
      entityType: d.entityType,
      entityKey: d.entityKey,
      affectedService: d.affectedService,
      status: 'open',
      severity: d.severity,
      confidence: d.confidence,
      confidenceBreakdown: d.confidenceBreakdown,
      firstSeen: iso(d.firstAt || now),
      lastSeen: iso(d.lastAt || now),
      lastDetectedAt: nowIso,
      detections: 1,
      lastCount: d.count,
      peakCount: d.count,
      threshold: d.threshold,
      windowSec: d.windowSec,
      suppressed: 0,
      evidence: d.evidence,
      details: d.details,
      recommendation: d.recommendation,
      sources: d.sources,
      createdAt: nowIso,
      updatedAt: nowIso,
      closedAt: null,
      reopenedFrom: existing ? existing.incidentId : null,
    };
    ops.push({ op: 'open', incident: inc, audit: auditFor('sentinel-incident-opened', inc) });
  }
  return { ops };
}

/** Manuelle Triage. Gibt { ok, incident, audit } oder { ok:false, error } zurueck. */
function transition(incident, nextStatus, { now = Date.now(), actor = null, note = '' } = {}) {
  if (!incident) return { ok: false, error: 'Incident nicht gefunden' };
  if (!STATUSES.includes(nextStatus)) return { ok: false, error: `status muss eines sein: ${STATUSES.join(', ')}` };
  if (incident.status === nextStatus) return { ok: true, incident, audit: null, unchanged: true };
  if (!(TRANSITIONS[incident.status] || []).includes(nextStatus)) {
    return { ok: false, error: `Uebergang ${incident.status} -> ${nextStatus} ist nicht erlaubt` };
  }
  const nowIso = iso(now);
  const inc = {
    ...incident,
    status: nextStatus,
    updatedAt: nowIso,
    closedAt: CLOSED_STATES.includes(nextStatus) ? nowIso : null,
  };
  const extra = [`status ${incident.status} -> ${nextStatus}`];
  if (actor) extra.push(`by=${String(actor).slice(0, 64)}`);
  if (note) extra.push(`note=${String(note).slice(0, 200)}`);
  return { ok: true, incident: inc, audit: auditFor('sentinel-incident-status', inc, extra) };
}

/** Wird der Incident gerade noch beobachtet? (Treffer im letzten Fenster + Toleranz) */
function isActive(incident, now = Date.now(), toleranceSec = 120) {
  if (!incident || !OPEN_STATES.includes(incident.status)) return false;
  const last = Date.parse(incident.lastDetectedAt || incident.updatedAt);
  if (!Number.isFinite(last)) return false;
  return now - last <= ((incident.windowSec || 600) + toleranceSec) * 1000;
}

module.exports = { reconcile, transition, isActive, STATUSES, OPEN_STATES, CLOSED_STATES, TRANSITIONS, AUDIT_TYPES };
