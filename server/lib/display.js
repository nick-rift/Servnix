'use strict';

/**
 * Reine Darstellungs-Logik fuer das Maßnahmen-/Event-Center.
 *
 * WICHTIG: Dieses Modul veraendert KEINEN Zustand und keine Agent-/Firewall-
 * Logik. Es ist die getestete "Quelle der Wahrheit" fuer die Algorithmen, die
 * das Frontend (public/app.js) fuer Filter, Suche, Gruppierung und Detailansicht
 * spiegelt. Gruppierung aendert nur die Anzeige - es wird NIE ein Event
 * entfernt oder unsichtbar gemacht; kritische Events bleiben einzeln.
 */

const actions = require('./actions');

// Kritische Event-Typen: werden nie zu einer Gruppe zusammengefasst.
const EV_CRITICAL = new Set(['usb-detected', 'shield-engage', 'shield-disengage', 'lockdown']);
// Kritische Aktions-Status: werden beim Einklappen nie versteckt.
const AC_CRITICAL = new Set(['failed', 'rolledback']);

/** Ordnet einer Aktion die zum Ziel (IP) passende Incident-ID zu. */
function incidentIdForAction(a, incidents = []) {
  const ip = a.target || (a.params && a.params.ip);
  if (!ip) return null;
  const inc = incidents.find((i) => i.entityType === 'sourceIp' && i.entityKey === ip);
  return inc ? inc.incidentId : null;
}

/** Trifft eine Aktion die Suche (Action-ID, IP, Incident-ID, Kind)? */
function actionMatchesQuery(a, query, incidents = []) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  const ip = a.target || (a.params && a.params.ip) || '';
  const incId = incidentIdForAction(a, incidents) || '';
  return [a.actionId, ip, incId, a.kind].filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
}

/**
 * Filtert Aktionen nach Status + Suche. Gibt eine NEUE Liste zurueck; das
 * Original bleibt unveraendert (nichts wird geloescht).
 */
function filterActions(list, { status = 'all', query = '', incidents = [] } = {}) {
  return (list || []).filter((a) => (status === 'all' || a.status === status) && actionMatchesQuery(a, query, incidents));
}

/**
 * Teilt die gefilterte Liste in "sichtbar" und "eingeklappt" auf.
 * Juengste `recent` plus alle kritischen bleiben sichtbar; der Rest wird
 * eingeklappt (aber nicht entfernt).
 */
function collapseActions(list, { recent = 5, collapse = true } = {}) {
  const shown = [];
  const older = [];
  let n = 0;
  for (const a of list || []) {
    const critical = AC_CRITICAL.has(a.status);
    if (collapse && !critical && n >= recent) { older.push(a); continue; }
    shown.push(a); n++;
  }
  return { shown, older };
}

/**
 * Gruppiert aufeinanderfolgende gleiche, nicht-kritische Events (gleicher Typ +
 * gleiche IP/Detail). Jede Gruppe behaelt ALLE Einzel-Events in `items`, damit
 * sie einzeln nachvollziehbar bleiben. Kein Event wird entfernt.
 */
function groupEvents(events, critical = EV_CRITICAL) {
  const groups = [];
  for (const e of events || []) {
    const key = e.type + '|' + (e.ip || e.detail || '');
    const last = groups[groups.length - 1];
    if (last && !critical.has(e.type) && last.key === key) { last.items.push(e); }
    else { groups.push({ key, type: e.type, items: [e] }); }
  }
  return groups;
}

/** Normalisiert einen Aktions-Datensatz fuer die Detailansicht. */
function actionDetail(rec) {
  if (!rec) return null;
  return {
    actionId: rec.actionId,
    status: rec.status || actions.status(rec),
    kind: rec.kind,
    target: rec.target || null,
    reason: rec.reason || null,
    confidence: typeof rec.confidence === 'number' ? rec.confidence : null,
    evidence: Array.isArray(rec.evidence) ? rec.evidence : [],
    healthcheck: rec.healthcheck || 'na',
    backup: rec.backup || null,
    expiresAt: rec.expiresAt || null,
    detail: rec.detail || null,
    canRollback: (rec.status || actions.status(rec)) === 'applied',
  };
}

module.exports = {
  EV_CRITICAL, AC_CRITICAL,
  incidentIdForAction, actionMatchesQuery, filterActions, collapseActions, groupEvents, actionDetail,
};
