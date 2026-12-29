'use strict';

/**
 * availabilityMode.js – Availability Protection Mode (reines Policy-Modell).
 *
 * ZIEL: Verfuegbarkeit. Der Server und die Webseiten sollen bei Angriffen
 * moeglichst ONLINE bleiben. Dieses Modul entscheidet NICHTS selbst und fuehrt
 * NICHTS aus – es beschreibt nur, welche Policy ein Profil pro Dienst bedeutet
 * und welches Profil zu beobachteten Signalen passt. Ausfuehrung/Backup/
 * Healthcheck/Rollback liegen in der Aktions-/Agent-Ebene.
 *
 * Grundregeln (Selbstausschlussschutz):
 *  - Ein Angriff auf EINEN Dienst darf nicht alle anderen abschalten -> jede
 *    Policy ist pro Dienst (web/ssh/mail/dashboard) getrennt.
 *  - Eine oeffentliche Webseite wird NIE durch die Management-Allowlist
 *    blockiert (die Allowlist gilt nur fuer Management-Dienste).
 *  - IPv4 und IPv6 werden gleich behandelt.
 *  - EMERGENCY wird NIE automatisch empfohlen – nur manuell/mit klarer Policy.
 *  - Lokaler Modus verhindert KEINE volumetrischen Provider-DDoS.
 */

const PROFILES = ['normal', 'elevated', 'attack', 'emergency'];
const PROFILE_RANK = { normal: 0, elevated: 1, attack: 2, emergency: 3 };

// Dienste, die unabhaengig voneinander behandelt werden.
const SERVICES = ['web', 'ssh', 'mail', 'dashboard'];

// Nur diese Dienste duerfen von der Management-Allowlist eingeschraenkt werden.
// 'web' und 'mail' (oeffentliche Dienste) NIE.
const MANAGEMENT_SERVICES = new Set(['ssh', 'dashboard']);

/**
 * Policy je Profil und Dienst. "blockMode":
 *   off              – keine automatische Sperre
 *   suspicious-slow  – verdaechtige Quellen verlangsamen/temporaer begrenzen
 *   confirmed-only   – NUR klar erkannte Angriffsmuster sperren
 *   lockdown         – nur erlaubte Quellen (Allowlist) – nur Management-Dienste!
 */
function policyFor(profile, service) {
  if (!PROFILES.includes(profile)) throw new Error('Unbekanntes Profil');
  if (!SERVICES.includes(service)) throw new Error('Unbekannter Dienst');
  const isPublic = !MANAGEMENT_SERVICES.has(service);

  const base = {
    profile, service, public: isPublic,
    managementAllowlistApplies: MANAGEMENT_SERVICES.has(service),
    ipv4: true, ipv6: true,            // immer beide Protokolle gleich
    keepEstablished: true,             // bestehende Verbindungen nicht abbrechen
  };

  switch (profile) {
    case 'normal':
      return { ...base, connPerIp: null, synRateLimit: null, httpTimeoutSec: 60, bodyLimitKb: 1024, blockMode: 'off' };
    case 'elevated':
      return { ...base, connPerIp: 40, synRateLimit: 'moderate', httpTimeoutSec: 20, bodyLimitKb: 256, blockMode: 'suspicious-slow' };
    case 'attack':
      // Oeffentliche Dienste bleiben erreichbar; nur klar erkannte Muster sperren.
      return {
        ...base,
        connPerIp: 20, synRateLimit: 'strict', httpTimeoutSec: 12, bodyLimitKb: 128,
        blockMode: 'confirmed-only',
        prioritizeStatic: isPublic,     // statische Inhalte moeglichst weiter ausliefern
        keepPortsOpen: isPublic ? [80, 443] : [],
      };
    case 'emergency':
      // Vollsperre NUR fuer Management-Dienste ueber Allowlist. Oeffentliche
      // Dienste werden auch hier nicht pauschal fuer alle gesperrt.
      return {
        ...base,
        connPerIp: 10, synRateLimit: 'strict', httpTimeoutSec: 8, bodyLimitKb: 64,
        blockMode: isPublic ? 'confirmed-only' : 'lockdown',
        requiresExplicitApproval: true,
        hasExpiry: true,
        autoRollback: true,
      };
    default:
      throw new Error('Unbekanntes Profil');
  }
}

/**
 * Empfiehlt ein Profil anhand beobachteter Signale – MONITOR-FIRST und
 * konservativ. EMERGENCY wird NIE automatisch empfohlen (Deckel bei 'attack').
 *
 * @param {object} s Signale:
 *   newConnRatePerSec, synRecv, cpuPct, confirmedAttack (bool),
 *   websiteReachable (bool)
 * @returns {{profile:string, reason:string, confidence:number, autoEmergencyBlocked:boolean}}
 */
function recommendProfile(s = {}) {
  const sig = {
    newConnRatePerSec: Number(s.newConnRatePerSec) || 0,
    synRecv: Number(s.synRecv) || 0,
    cpuPct: Number(s.cpuPct) || 0,
    confirmedAttack: !!s.confirmedAttack,
    websiteReachable: s.websiteReachable !== false,
  };

  let profile = 'normal';
  let reason = 'Normaler Betrieb – keine auffaelligen Signale.';
  let confidence = 0.5;

  // Erhoehte Last/verdaechtige Muster -> ELEVATED (nur verschaerfen, nicht sperren)
  if (sig.synRecv > 500 || sig.newConnRatePerSec > 200 || sig.cpuPct > 80) {
    profile = 'elevated';
    reason = 'Erhoehte Verbindungslast – Limits verschaerfen, Besucher bleiben erreichbar.';
    confidence = 0.6;
  }
  // Klar erkannter Angriff -> ATTACK (nur bestaetigte Muster sperren)
  if (sig.confirmedAttack && (sig.synRecv > 1000 || sig.newConnRatePerSec > 500)) {
    profile = 'attack';
    reason = 'Klar erkanntes Angriffsmuster – nur bestaetigte Quellen sperren, Port 80/443 bleiben offen.';
    confidence = 0.8;
  }

  // EMERGENCY wird hier NIEMALS automatisch gesetzt.
  return { profile, reason, confidence, autoEmergencyBlocked: true };
}

/**
 * Pruefung VOR einem Emergency-Lockdown: Wuerde er die (erreichbare) Webseite
 * offline nehmen? Dann ist er zu gefaehrlich fuer eine automatische Ausloesung.
 */
function wouldTakeWebsiteOffline(profile, ctx = {}) {
  if (profile !== 'emergency') return false;
  // Ein Lockdown wuerde oeffentliche Dienste treffen, wenn er nicht auf
  // Management-Dienste beschraenkt ist.
  const scope = ctx.scope || 'all';
  const webReachable = ctx.websiteReachable !== false;
  return webReachable && scope === 'all';
}

/**
 * Darf das Profil automatisch (ohne menschliche Freigabe) gesetzt werden?
 * EMERGENCY nie; alles andere ja.
 */
function canAutoApply(profile) {
  return PROFILES.includes(profile) && profile !== 'emergency';
}

/** Wird ein Dienst durch die Management-Allowlist eingeschraenkt? (web/mail nie) */
function managementAllowlistAppliesTo(service) {
  return MANAGEMENT_SERVICES.has(service);
}

module.exports = {
  PROFILES, PROFILE_RANK, SERVICES, MANAGEMENT_SERVICES,
  policyFor, recommendProfile, wouldTakeWebsiteOffline, canAutoApply, managementAllowlistAppliesTo,
};
