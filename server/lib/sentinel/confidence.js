'use strict';

/**
 * sentinel/confidence.js - deterministisches, transparentes Konfidenzmodell.
 *
 *   confidence = min(CAP, baseConfidence × strength × sourceQuality)
 *
 *   strength (Modus "threshold"):  min(1, 0.7 + 0.3 × (count/threshold − 1))
 *       -> 0,70 genau an der Schwelle, 1,00 ab doppelter Schwelle
 *   strength (Modus "measured"):   1,00  (direkt gemessener Zustand, z. B.
 *       "Dienst ist failed", "Webcheck schlaegt fehl")
 *   sourceQuality: 1,00 vollstaendige Quelle · 0,90 Live-Stichprobe ·
 *       0,85 Fallback-Quelle oder uebersprungene Zeilen ohne Zeitstempel
 *
 * CAP = 0,95: Regeln liefern Indizien, keine Gewissheit. Jede Bewertung
 * enthaelt ihre vollstaendige Aufschluesselung - keine Magie, keine Zufallswerte.
 */

const CAP = 0.95;
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

function round3(n) { return Math.round(n * 1000) / 1000; }

function strengthOf(count, threshold, mode = 'threshold') {
  if (mode === 'measured') return 1;
  const t = Number(threshold) > 0 ? Number(threshold) : 1;
  const c = Math.max(0, Number(count) || 0);
  return round3(Math.max(0.7, Math.min(1, 0.7 + 0.3 * (c / t - 1))));
}

/**
 * @returns {{ value:number, breakdown:Array<{factor:string,value:number,note:string}> }}
 */
function score({ baseConfidence, count, threshold, mode = 'threshold', sourceQuality = 1 }) {
  const base = Math.max(0, Math.min(1, Number(baseConfidence) || 0));
  const strength = strengthOf(count, threshold, mode);
  const quality = Math.max(0, Math.min(1, Number(sourceQuality) || 0));
  const raw = base * strength * quality;
  const value = round3(Math.min(CAP, raw));
  const breakdown = [
    { factor: 'baseConfidence', value: base, note: 'Grundkonfidenz des Scenarios' },
    {
      factor: 'strength', value: strength,
      note: mode === 'measured' ? 'direkt gemessener Zustand' : `${count} Treffer bei Schwelle ${threshold}`,
    },
    { factor: 'sourceQuality', value: quality, note: quality >= 1 ? 'vollstaendige Quelle' : quality >= 0.9 ? 'Live-Stichprobe' : 'Fallback-Quelle oder uebersprungene Zeilen' },
  ];
  if (raw > CAP) breakdown.push({ factor: 'cap', value: CAP, note: 'Obergrenze: Regeln liefern Indizien, keine Gewissheit' });
  return { value, breakdown };
}

/** Schweregrad: Grundwert, ab 4 × Schwelle eine Stufe hoeher (max. maxSeverity). */
function severityFor({ severity, maxSeverity, count, threshold, mode = 'threshold' }) {
  const baseIdx = Math.max(0, SEVERITIES.indexOf(severity));
  const maxIdx = maxSeverity && SEVERITIES.includes(maxSeverity) ? SEVERITIES.indexOf(maxSeverity) : baseIdx;
  let idx = baseIdx;
  if (mode !== 'measured' && Number(threshold) > 0 && Number(count) >= 4 * Number(threshold)) idx = Math.min(baseIdx + 1, maxIdx);
  return SEVERITIES[Math.min(idx, Math.max(baseIdx, maxIdx))];
}

function compareSeverity(a, b) {
  return SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b);
}

module.exports = { score, severityFor, strengthOf, compareSeverity, CAP, SEVERITIES };
