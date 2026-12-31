#!/usr/bin/env node
'use strict';

/**
 * cli-sentinel.js - einmaliger, LESENDER Servnix-Sentinel-Lauf (rules-only).
 *
 *   node server/cli-sentinel.js              # Analyse anzeigen, NICHTS speichern
 *   node server/cli-sentinel.js --json       # Ergebnis als JSON
 *   node server/cli-sentinel.js --persist    # zusaetzlich in die Sentinel-Tabellen
 *                                            # schreiben (wie der Agent)
 *
 * Fuehrt nie eine Aktion aus. Ohne Root sind Kernel-/Auth-Logs evtl. nicht
 * lesbar - das wird ehrlich als "unavailable" angezeigt.
 */

require('dotenv').config();
require('./lib/settings');

const sentinel = require('./lib/sentinel');

const args = new Set(process.argv.slice(2));
const asJson = args.has('--json');
const persist = args.has('--persist');

const ICON = { available: '✅', not_configured: '⚪', unavailable: '⛔', active: '✅', error: '❌' };
const SEV = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', info: '⬜' };

(async () => {
  const res = await sentinel.runOnce({ persist });
  if (res.skipped) { console.error(res.reason); process.exit(2); }
  const { run, detections } = res;

  if (asJson) {
    process.stdout.write(JSON.stringify({ run, detections }, null, 2) + '\n');
    return;
  }

  console.log(`\nServnix Sentinel · Modus ${run.mode} · ${run.durationMs} ms · ${persist ? 'gespeichert' : 'nicht gespeichert (lesender Testlauf)'}`);
  console.log('\nQuellen:');
  for (const [id, s] of Object.entries(run.sources)) {
    const lines = s.lines != null ? ` · ${s.parsed}/${s.lines} Zeilen ausgewertet` : '';
    console.log(`  ${ICON[s.status] || '•'} ${id.padEnd(15)} ${s.status}${s.origin ? ` (${s.origin})` : ''}${lines}${s.reason ? `\n      ${s.reason}` : ''}`);
  }
  console.log('\nScenarios:');
  for (const [id, s] of Object.entries(run.scenarios)) {
    console.log(`  ${ICON[s.status] || '•'} ${id.padEnd(12)} ${s.status}${s.findings ? ` · ${s.findings} Treffer` : ''}${s.reason ? ` - ${s.reason}` : ''}`);
  }
  console.log(`\nDetections: ${detections.length}`);
  for (const d of detections) {
    const r = d.recommendation;
    console.log(`  ${SEV[d.severity] || '•'} ${d.scenarioId} ${d.entityType}=${d.entityKey} · ${d.count} (Schwelle ${d.threshold}) · Konfidenz ${d.confidence}`);
    console.log(`      Empfehlung: ${r.type}${r.target ? ` ${r.target}` : ''} · automatisch: nein · Freigabe noetig: ${r.requiresApproval ? 'ja' : 'n/a'}`);
    for (const g of r.downgrades) console.log(`      ↳ ${g}`);
  }
  if (run.errors.length) console.log(`\nFehler: ${run.errors.join('; ')}`);
  console.log('\nHinweis: Der Sentinel fuehrt keine Aktionen aus. Empfehlungen erfordern eine manuelle Freigabe.\n');
})().catch((err) => {
  console.error('Sentinel-Lauf fehlgeschlagen:', err && err.message ? err.message : err);
  process.exit(1);
});
