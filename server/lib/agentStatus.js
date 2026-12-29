'use strict';

/**
 * agentStatus.js - berechnet den Gesamt-Schutzstatus fuer den grossen
 * Statusbereich oben im Dashboard. Rein & testbar: nimmt den gemessenen
 * Zustand entgegen und leitet daraus EHRLICH den Status ab.
 *
 * Grundsatz: Gruen ("protected") NUR, wenn der Agent wirklich laeuft und die
 * Daten frisch sind. Unbekannt/veraltet -> niemals gruen.
 *
 * Status:
 *   protected   - Agent laeuft, keine aktiven ernsten Incidents, Daten frisch
 *   limited     - Agent laeuft, aber Schutz unvollstaendig / Daten teilweise alt
 *   attack      - aktive Incidents mit hohem/kritischem Schweregrad
 *   emergency   - Notfall-Lockdown aktiv
 *   agent_down  - kein frischer Heartbeat (Agent ausgefallen/aus)
 *   stale       - Daten veraltet (Live-Verbindung/letzte Messung zu alt)
 */

const LEVELS = ['protected', 'limited', 'attack', 'emergency', 'agent_down', 'stale'];

function compute({ heartbeat, shieldActive, incidents, protection, dataAgeSec, now } = {}) {
  const hb = heartbeat || { alive: false, at: null, ageSec: null };
  const active = Array.isArray(incidents) ? incidents.filter((i) => ['open', 'investigating'].includes(i.status)) : [];
  const serious = active.filter((i) => i.severity === 'high' || i.severity === 'critical');

  let status;
  let color; // 'green' | 'orange' | 'red' | 'grey'
  if (shieldActive) {
    status = 'emergency';
    color = 'red';
  } else if (!hb.alive) {
    status = 'agent_down';
    color = 'grey'; // unbekannt -> NICHT gruen
  } else if (serious.length > 0) {
    status = 'attack';
    color = 'red';
  } else if (typeof dataAgeSec === 'number' && dataAgeSec > 120) {
    status = 'stale';
    color = 'orange';
  } else if (protection && (protection.guardDown || (protection.level && protection.level !== 'strong' && protection.level !== 'ok'))) {
    status = 'limited';
    color = 'orange';
  } else {
    status = 'protected';
    color = 'green';
  }

  return {
    status,
    color,
    agentRunning: Boolean(hb.alive),
    lastHeartbeat: hb.at || null,
    heartbeatAgeSec: hb.ageSec,
    activeIncidents: active.length,
    seriousIncidents: serious.length,
    at: now ? new Date(now).toISOString() : new Date().toISOString(),
  };
}

module.exports = { compute, LEVELS };
