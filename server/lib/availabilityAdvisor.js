'use strict';

/**
 * availabilityAdvisor.js – erzeugt READ-ONLY Handlungsempfehlungen zur
 * Verfuegbarkeit. Dieses Modul AENDERT NICHTS: keine Firewall-Aenderung, keine
 * Sperre, kein Rate-Limit-Wechsel, kein Lockdown. Es schlaegt nur vor.
 *
 * Jede Empfehlung ist bewusst "auto:false, requiresApproval:true" und nennt:
 *   reason, evidence[], confidence, affectedService, expectedImpact,
 *   couldTakeWebsiteOffline, expirySec, hasBackup, hasRollback.
 *
 * Harte Regeln:
 *  - Eine oeffentliche Webseite wird NIE als "blockieren" empfohlen.
 *  - EMERGENCY-Lockdown wird NIE automatisch empfohlen.
 *  - Nur klar erkannte (confirmed) Quellen werden als Sperre vorgeschlagen.
 */

const availabilityMode = require('./availabilityMode');

const DEFAULT_EXPIRY = 1800; // 30 min – empfohlene Ablaufzeit fuer temporaere Massnahmen

function clampConfidence(c) {
  const n = Number(c);
  if (!isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

/**
 * @param {object} signals
 *   newConnRatePerSec, synRecv, cpuPct, ramPct, diskPct, confirmedAttack,
 *   websiteReachable, suspiciousSources:[{ip, hits, confidence, shared}],
 *   failedServices:[{unit, public}]
 * @returns {{ profile:string, profileReason:string, recommendations:object[] }}
 */
function recommend(signals = {}) {
  const s = {
    newConnRatePerSec: Number(signals.newConnRatePerSec) || 0,
    synRecv: Number(signals.synRecv) || 0,
    cpuPct: Number(signals.cpuPct) || 0,
    ramPct: Number(signals.ramPct) || 0,
    diskPct: Number(signals.diskPct) || 0,
    confirmedAttack: !!signals.confirmedAttack,
    websiteReachable: signals.websiteReachable !== false,
    suspiciousSources: Array.isArray(signals.suspiciousSources) ? signals.suspiciousSources : [],
    failedServices: Array.isArray(signals.failedServices) ? signals.failedServices : [],
  };

  const prof = availabilityMode.recommendProfile(s);
  const recs = [];
  let seq = 0;
  const add = (r) => recs.push({
    id: 'rec-' + (++seq),
    auto: false,                 // READ-ONLY: niemals automatisch
    requiresApproval: true,
    expirySec: DEFAULT_EXPIRY,
    hasBackup: true,
    hasRollback: true,
    ...r,
    confidence: clampConfidence(r.confidence),
  });

  // 1) Erhoehte Last -> Rate-Limits verschaerfen (Web bleibt erreichbar)
  if (availabilityMode.PROFILE_RANK[prof.profile] >= availabilityMode.PROFILE_RANK.elevated) {
    add({
      action: 'tighten-ratelimit',
      target: { service: 'web' },
      actionable: true,
      affectedService: 'web',
      reason: 'Erhoehte Verbindungslast – Rate-Limits/Timeouts verschaerfen, um die Webseite erreichbar zu halten.',
      evidence: [`synRecv=${s.synRecv}`, `newConn/s=${s.newConnRatePerSec}`, `cpu=${s.cpuPct}%`].filter((e) => !/=0( |$|%)/.test(e)),
      confidence: prof.confidence,
      expectedImpact: 'Verdaechtige Quellen werden verlangsamt; normale Besucher bleiben erreichbar.',
      couldTakeWebsiteOffline: false,   // Verschaerfung legt die Seite nicht lahm
      profileSuggested: prof.profile,
    });
  }

  // 2) Klar erkannte Angreifer-IPs -> einzelne Quelle sperren (NIE die ganze Seite)
  for (const src of s.suspiciousSources) {
    const conf = clampConfidence(src.confidence);
    if (!src.ip || conf < 0.8) continue;          // nur hohe Konfidenz
    if (src.shared) {                             // gemeinsame Provider-IP schuetzen
      add({
        action: 'review-shared-source',
        affectedService: 'web',
        reason: `Quelle ${src.ip} faellt auf, ist aber moeglicherweise eine gemeinsame Provider-IP – NICHT automatisch sperren.`,
        evidence: [`ip=${src.ip}`, `hits=${src.hits || '?'}`, 'shared-provider'],
        confidence: conf,
        expectedImpact: 'Manuelle Pruefung empfohlen; eine Sperre koennte unbeteiligte Nutzer treffen.',
        couldTakeWebsiteOffline: false,
        hasBackup: false, hasRollback: false,
      });
      continue;
    }
    add({
      action: 'block-confirmed-source',
      target: { ip: src.ip },
      actionable: true,
      affectedService: 'web',
      reason: `Klar erkanntes Angriffsmuster von ${src.ip} – einzelne Quelle sperren (Port 80/443 bleiben offen).`,
      evidence: [`ip=${src.ip}`, `hits=${src.hits || '?'}`, 'confirmed-pattern'],
      confidence: conf,
      expectedImpact: `Nur ${src.ip} wird abgewiesen; die Webseite bleibt fuer alle anderen erreichbar.`,
      couldTakeWebsiteOffline: false,
    });
  }

  // 3) Voller/zunehmend voller Datentraeger -> Logrotation/Aufraeumen (Verfuegbarkeitsrisiko)
  if (s.diskPct >= 85) {
    add({
      action: 'rotate-logs-free-disk',
      affectedService: 'system',
      reason: 'Wenig freier Speicher – Logrotation/Aufraeumen empfohlen, bevor Dienste wegen vollem Datentraeger ausfallen.',
      evidence: [`disk=${s.diskPct}%`],
      confidence: s.diskPct >= 95 ? 0.95 : 0.7,
      expectedImpact: 'Gibt Speicher frei und verhindert Ausfaelle durch vollen Datentraeger.',
      couldTakeWebsiteOffline: false,
      hasBackup: false,
    });
  }

  // 4) Ausgefallener Dienst -> Hinweis (nur Empfehlung, kein Auto-Neustart)
  for (const f of s.failedServices) {
    add({
      action: 'investigate-service',
      affectedService: f.unit || 'service',
      reason: `Dienst ${f.unit} ist ausgefallen – pruefen und ggf. manuell neu starten.`,
      evidence: [`unit=${f.unit}`, 'state=failed/inactive'],
      confidence: 0.9,
      expectedImpact: f.public
        ? 'Betrifft einen oeffentlichen Dienst – Wiederherstellung priorisieren.'
        : 'Betrifft einen internen Dienst.',
      couldTakeWebsiteOffline: false,
      hasBackup: false, hasRollback: false,
    });
  }

  return {
    profile: prof.profile,
    profileReason: prof.reason,
    autoEmergencyBlocked: true,     // Emergency-Lockdown wird nie automatisch empfohlen
    recommendations: recs,
  };
}

module.exports = { recommend, DEFAULT_EXPIRY };
