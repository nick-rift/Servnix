'use strict';

/**
 * healthcheck.js - prueft nach einer Schutzmassnahme, ob der Server weiter
 * sicher erreichbar/funktionsfaehig ist. Schlaegt ein Healthcheck fehl, rollt
 * das Aktions-Framework die Aenderung automatisch zurueck.
 *
 * Kernprinzip Selbstaussperr-Schutz: eine Aktion darf den Management-Zugang
 * (SSH + Dashboard-Allowlist) niemals kappen.
 */

const allowlist = require('./allowlist');

/**
 * Management-Integritaet: die Allowlist muss vorhanden und konsistent sein und
 * darf die angegebene Admin-Quelle (z.B. die SSH-Client-IP) nicht blockieren.
 */
function managementIntact({ adminIp, requireAllowlist = false } = {}) {
  const guard = allowlist.guardList();
  if (requireAllowlist && guard.length === 0) {
    return { ok: false, reason: 'Management-Allowlist ist leer - Aktion wuerde den Admin aussperren' };
  }
  if (adminIp && !allowlist.isAllowlisted(adminIp)) {
    // Admin-IP ist nicht ausdruecklich erlaubt -> riskant fuer Lockdown-artige Aktionen.
    return { ok: false, reason: `Admin-IP ${adminIp} steht nicht auf der Allowlist`, soft: true };
  }
  return { ok: true };
}

/**
 * Fuehrt eine Liste von Checks aus. Jeder Check ist eine async/ sync Funktion,
 * die { ok, reason } zurueckgibt. Erster harter Fehler (ok:false, !soft) bricht ab.
 */
async function runChecks(checks = []) {
  const results = [];
  for (const c of checks) {
    let r;
    try {
      r = await c();
    } catch (err) {
      r = { ok: false, reason: `Healthcheck-Fehler: ${err.message}` };
    }
    results.push(r);
    if (!r.ok && !r.soft) return { ok: false, failed: r, results };
  }
  return { ok: true, results };
}

module.exports = { managementIntact, runChecks };
