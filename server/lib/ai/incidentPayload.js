'use strict';

/**
 * ai/incidentPayload.js – der EINZIGE erlaubte Weg, Daten fuer eine
 * KI-Analyse zu bauen.
 *
 *   - Eingabe sind deduplizierte Sentinel-Incidents, NIE einzelne Logzeilen.
 *   - Pro Incident nur zusammengefasste Felder (Scenario, Schwere, Zaehler,
 *     Zeitraum, betroffener Dienst, Konfidenz, wenige gekuerzte Belegtexte).
 *   - Hoechstens MAX_INCIDENTS Incidents und MAX_EVIDENCE Belege je Incident.
 *   - Das Ergebnis ist "gebrandet": das Gateway lehnt jede Eingabe ab, die nicht
 *     von build() stammt (rohe Strings, Arrays von Logzeilen, fremde Objekte).
 * Die eigentliche Bereinigung (Secrets, PII) macht danach ai/privacy.js.
 */

const MAX_INCIDENTS = 20;
const MAX_EVIDENCE = 5;
const BUILT = new WeakSet();

const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null);
const numOr = (v) => (Number.isFinite(Number(v)) ? Number(v) : null);

function summarize(i) {
  const ev = Array.isArray(i.evidence) ? i.evidence : [];
  return {
    scenarioId: str(i.scenarioId, 20),
    title: str(i.title, 120),
    severity: str(i.severity, 12),
    status: str(i.status, 16),
    entityType: str(i.entityType, 20),
    entity: str(i.entityKey, 80),
    affectedService: str(i.affectedService, 40),
    count: numOr(i.count ?? i.occurrences),
    firstSeen: str(i.firstSeen, 40),
    lastSeen: str(i.lastSeen, 40),
    confidence: numOr(i.confidence),
    evidence: ev.slice(0, MAX_EVIDENCE).map((e) => (typeof e === 'string' ? e : (e && (e.summary || e.text || e.message)) || '')).map((s) => String(s).slice(0, 200)),
  };
}

/** @param {object[]} incidents Sentinel-Incidents */
function build(incidents, { purpose = 'incident-analysis' } = {}) {
  if (!Array.isArray(incidents)) throw new TypeError('incidents-array-required');
  const list = incidents.filter((i) => i && typeof i === 'object' && typeof i.scenarioId === 'string');
  const payload = {
    kind: 'servnix-incident-summary',
    purpose: purpose === 'scheduled-analysis' ? 'scheduled-analysis' : 'incident-analysis',
    totalIncidents: list.length,
    included: Math.min(list.length, MAX_INCIDENTS),
    incidents: list.slice(0, MAX_INCIDENTS).map(summarize),
  };
  BUILT.add(payload);
  return payload;
}

function isBuilt(p) { return !!p && typeof p === 'object' && BUILT.has(p); }

module.exports = { build, isBuilt, MAX_INCIDENTS, MAX_EVIDENCE };
