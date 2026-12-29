'use strict';

/**
 * protectionMode.js - die Betriebsmodi der Protection Engine.
 *
 *   monitor    - nur beobachten & protokollieren, NICHTS automatisch sperren
 *   recommend  - Vorschlaege erzeugen, aber nicht ausfuehren
 *   safe_auto  - nur sichere, reversible Aktionen automatisch (Standard)
 *   full_auto  - auch eingreifende Aktionen automatisch
 *   emergency  - Lockdown: alles ausser Allowlist blockieren
 *
 * Der Modus entscheidet EHRLICH, ob eine automatische Massnahme ausgefuehrt
 * werden darf. Jede Auto-Aktion fragt vorher shouldAutoApply(risk).
 */

const MODES = ['monitor', 'recommend', 'safe_auto', 'full_auto', 'emergency'];

function current() {
  const m = (process.env.PROTECTION_MODE || 'safe_auto').toLowerCase();
  return MODES.includes(m) ? m : 'safe_auto';
}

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

module.exports = { MODES, current, shouldAutoApply, label };
