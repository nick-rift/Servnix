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

const LEVELS = ['protected', 'limited', 'attack', 'emergency', 'agent_down', 'agent_stale', 'agent_not_installed', 'agent_unreachable', 'agent_unknown', 'stale'];

// Agent-Zustand aus dem Heartbeat. Nur "active" darf zu einem gruenen Gesamtstatus fuehren.
const AGENT_STATUS = { down: 'agent_down', heartbeat_stale: 'agent_stale', not_installed: 'agent_not_installed', unreachable: 'agent_unreachable', unknown: 'agent_unknown' };
function agentStateOf(hb, agentInstalled) {
  if (hb.alive) return 'active';
  switch (hb.reason) {
    case 'stopped': return 'down';
    case 'unreadable': return 'unreachable';
    case 'invalid': return 'unknown';
    case 'missing': return agentInstalled === false ? 'not_installed' : 'down';
    case 'stale': {
      const maxStale = Math.max((Number(hb.intervalSeconds) || 60) * 10, 600);
      return typeof hb.ageSec === 'number' && hb.ageSec <= maxStale ? 'heartbeat_stale' : 'down';
    }
    default: return 'down'; // ohne Grund (aeltere Aufrufer): wie bisher
  }
}

function compute({ heartbeat, shieldActive, incidents, protection, dataAgeSec, now, agentInstalled } = {}) {
  const hb = heartbeat || { alive: false, at: null, ageSec: null };
  const agentState = agentStateOf(hb, agentInstalled);
  const active = Array.isArray(incidents) ? incidents.filter((i) => ['open', 'investigating'].includes(i.status)) : [];
  const serious = active.filter((i) => i.severity === 'high' || i.severity === 'critical');

  let status;
  let color; // 'green' | 'orange' | 'red' | 'grey'
  if (shieldActive) {
    status = 'emergency';
    color = 'red';
  } else if (!hb.alive) {
    status = AGENT_STATUS[agentState] || 'agent_down';
    color = agentState === 'heartbeat_stale' ? 'orange' : 'grey'; // unbekannt -> NICHT gruen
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
    agentState,
    heartbeatReason: hb.reason || null,
    lastHeartbeat: hb.at || null,
    heartbeatAgeSec: hb.ageSec,
    activeIncidents: active.length,
    seriousIncidents: serious.length,
    at: now ? new Date(now).toISOString() : new Date().toISOString(),
  };
}

module.exports = { compute, agentStateOf, LEVELS, AGENT_STATUS };
