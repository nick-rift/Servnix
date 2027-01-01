'use strict';

/**
 * protectionMode.js - die Betriebsmodi der Protection Engine.
 *
 *   monitor    - nur beobachten & protokollieren, NICHTS automatisch sperren
 *   recommend  - Vorschlaege erzeugen, aber nicht ausfuehren (STANDARD)
 *   safe_auto  - nur sichere, reversible Aktionen automatisch (ausdrueckliches Opt-in)
 *   full_auto  - auch eingreifende Aktionen automatisch (ausdrueckliches Opt-in)
 *   emergency  - Lockdown: alles ausser Allowlist blockieren (ausdrueckliches Opt-in)
 *
 * Automatisches Sperren gibt es nur, wenn ein Auto-Modus ausdruecklich gesetzt ist.
 * Fehlt der Wert oder ist er ungueltig, gilt "recommend" (nie ein Auto-Modus).
 * Manuelle Sperren und vom Admin freigegebene Entscheidungen sind in jedem Modus moeglich.
 *
 * Der Modus entscheidet EHRLICH, ob eine automatische Massnahme ausgefuehrt
 * werden darf. Jede Auto-Aktion fragt vorher shouldAutoApply(risk).
 */

const MODES = ['monitor', 'recommend', 'safe_auto', 'full_auto', 'emergency'];
const DEFAULT_MODE = 'recommend';
const AUTO_MODES = new Set(['safe_auto', 'full_auto', 'emergency']);

function current(env = process.env) {
  const m = String(env.PROTECTION_MODE || DEFAULT_MODE).trim().toLowerCase();
  return MODES.includes(m) ? m : DEFAULT_MODE;
}

/** Sperrt Servnix in diesem Modus automatisch? */
function isAuto(mode = current()) { return AUTO_MODES.has(mode); }

/** Was ist in welchem Modus moeglich (fuer Doku, Dashboard und Tests). */
const CAPABILITIES = Object.freeze({
  // monitor und recommend verhalten sich in dieser Version gleich: keine Automatik, Empfehlungen ja
  monitor: { autoSafe: false, autoIntrusive: false, recommendations: true, manual: true },
  recommend: { autoSafe: false, autoIntrusive: false, recommendations: true, manual: true },
  safe_auto: { autoSafe: true, autoIntrusive: false, recommendations: true, manual: true },
  full_auto: { autoSafe: true, autoIntrusive: true, recommendations: true, manual: true },
  emergency: { autoSafe: true, autoIntrusive: true, recommendations: true, manual: true },
});

/**
 * Darf eine automatische Aktion mit gegebenem Risiko im aktuellen Modus laufen?
 * risk: 'safe' (reversibel, zielgerichtet) | 'intrusive' (eingreifend).
 */
function shouldAutoApply(risk = 'safe', mode = current()) {
  switch (mode) {
    case 'monitor':
    case 'recommend':
      return false;
    case 'safe_auto':
      return risk === 'safe';
    case 'full_auto':
    case 'emergency':
      return true;
    default:
      return false;
  }
}

function label(mode = current()) {
  return {
    monitor: 'Monitor (nur beobachten)',
    recommend: 'Recommend (nur Vorschläge)',
    safe_auto: 'Safe Auto (sichere Aktionen)',
    full_auto: 'Full Auto (alle Aktionen)',
    emergency: 'Emergency Lockdown',
  }[mode] || mode;
}

module.exports = { MODES, DEFAULT_MODE, current, isAuto, shouldAutoApply, label, CAPABILITIES };
