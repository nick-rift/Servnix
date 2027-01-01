#!/usr/bin/env node
'use strict';
/**
 * Secret-Scan ueber die Git-Historie (fuer CI und lokal).
 *
 *   node scripts/ci/secret-scan-history.cjs [<rev-range>]   (Standard: HEAD = alle erreichbaren Commits)
 *
 * Prueft jede HINZUGEFUEGTE Zeile jedes Commits auf tokenaehnliche Werte. Seit der Bereinigung
 * stehen in Tests keine solchen Werte mehr im Klartext (sie werden zur Laufzeit zusammengesetzt),
 * deshalb schlaegt JEDER Treffer fehl – auch eine Attrappe.
 * Ausgegeben werden nur Commit, Datei und Muster, NIE der gefundene Wert.
 * Bei einem flachen Klon wird nur die vorhandene Historie geprueft (Hinweis wird ausgegeben).
 */
const { execFileSync } = require('child_process');

const PATTERNS = [
  ['OpenAI/Anthropic-Key', /sk-(?:ant-|proj-|test-)?[A-Za-z0-9_-]{20,}/],
  ['AWS-Access-Key', /AKIA[0-9A-Z]{16}/],
  ['GitHub-Token', /gh[pousr]_[A-Za-z0-9]{30,}/],
  ['Slack-Token', /xox[baprs]-[A-Za-z0-9-]{10,}/],
  ['Google-API-Key', /AIza[0-9A-Za-z_-]{35}/],
  ['Privater Schluessel (PEM)', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['WireGuard-PrivateKey', /PrivateKey\s*=\s*[A-Za-z0-9+/]{43}=/],
  ['bcrypt-/scrypt-Hash', /\$(?:2[aby]|scrypt)\$[^\s'"]{40,}/],
];
const git = (args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 1 << 30 });

const range = process.argv[2] || 'HEAD';
const shallow = git(['rev-parse', '--is-shallow-repository']).trim() === 'true';
const revs = git(['rev-list', range]).split('\n').filter(Boolean);
const hits = [];
for (const rev of revs) {
  let file = '';
  for (const line of git(['show', '--format=', '--no-color', '--unified=0', rev]).split('\n')) {
    if (line.startsWith('+++ ')) { file = line.slice(6); continue; }
    if (!line.startsWith('+')) continue;
    for (const [name, re] of PATTERNS) if (re.test(line)) hits.push(`${rev.slice(0, 10)} ${file}: ${name}`);
  }
}
if (shallow) console.log('Hinweis: flacher Klon – nur die vorhandene Historie wurde geprueft (in CI fetch-depth: 0).');
console.log(`Secret-Scan Historie (${range}): ${revs.length} Commits, ${hits.length} Treffer.`);
for (const h of [...new Set(hits)]) console.log(`  TREFFER ${h}`);
process.exit(hits.length ? 1 : 0);
