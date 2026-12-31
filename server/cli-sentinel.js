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

const args = new Set(process.argv.slice(2));
const asJson = args.has('--json');
const persist = args.has('--persist');

// Lesender Lauf = echter Read-only-Modus der Datenbank. MUSS vor jedem require
// stehen, das db.js laedt: keine Migration, kein Anlegen von Datei/Ordner,
// kein Schreiben. Nur mit --persist wird wie im Agenten geschrieben.
if (!persist) process.env.SERVNIX_DB_READONLY = '1';

require('./lib/loadEnv').loadEnv(); // .env relativ zum Repository, nicht zum Arbeitsverzeichnis
require('./lib/settings');

const sentinel = require('./lib/sentinel');
const db = require('./lib/db');

const ICON = { available: '✅', not_configured: '⚪', unavailable: '⛔', active: '✅', error: '❌' };
const SEV = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', info: '⬜' };

(async () => {
  const res = await sentinel.runOnce({ persist });
  if (res.skipped) { console.error(res.reason); process.exit(2); }
  const { run, detections } = res;

  if (asJson) {
    const d = db.get();
    const database = { readOnly: d.readOnly === true, exists: d.exists !== false, snapshot: d.snapshot === true, schemaVersion: d.schemaVersion ?? null, migrations: d.migrations };
    process.stdout.write(JSON.stringify({ run, detections, database }, null, 2) + '\n');
    return;
  }

  console.log(`\nServnix Sentinel · Modus ${run.mode} · ${run.durationMs} ms · ${persist ? 'gespeichert' : 'nicht gespeichert (lesender Testlauf)'}`);
  if (!persist) {
    const d = db.get();
    console.log(d.exists === false
      ? 'Datenbank: nicht vorhanden – nichts angelegt (Read-only-Modus)'
      : `Datenbank: read-only-Snapshot (private Kopie), keine Migration, Datenordner unberuehrt (Schema-Stand ${d.schemaVersion ?? 'unbekannt'} von ${d.migrations})`);
  }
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
