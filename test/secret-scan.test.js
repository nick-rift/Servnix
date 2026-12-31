'use strict';

/**
 * Etappe 12: Secret-Scan des Repositorys (alle versionierten und neuen, nicht
 * ignorierten Dateien). Echte Schluessel duerfen nirgends stehen; Test-Attrappen
 * nur unter test/ und nur, wenn sie erkennbar unecht sind.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { test } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const PATTERNS = [
  ['OpenAI/Anthropic-Key', /sk-(?:ant-|proj-|test-)?[A-Za-z0-9_-]{20,}/g],
  ['AWS-Access-Key', /AKIA[0-9A-Z]{16}/g],
  ['GitHub-Token', /gh[pousr]_[A-Za-z0-9]{36}/g],
  ['Slack-Token', /xox[baprs]-[A-Za-z0-9-]{10,}/g],
  ['Google-API-Key', /AIza[0-9A-Za-z_-]{35}/g],
  ['Privater Schluessel (PEM)', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ['WireGuard-PrivateKey', /PrivateKey\s*=\s*[A-Za-z0-9+/]{43}=/g],
  ['bcrypt-/scrypt-Hash', /\$(?:2[aby]|scrypt)\$[^\s'"]{40,}/g],
];
// Attrappe = enthaelt eindeutig unechte Bestandteile
const FAKE = /TEST|EXAMPLE|0123456789|1234567890|9876543210|abcdefghij|ABCDEFGHIJ|AbCdEf|GEHEIM|([A-Za-z0-9])\1{3}/;
const BINARY = /\.(png|jpe?g|ico|gif|webp|woff2?|ttf|otf|pdf|zip|gz|db)$/i;
const FORBIDDEN_FILES = /(^|\/)(\.env|.*\.pem|.*\.key|identity\.json|sessions\.json|fw-commands\.json|servnix\.db.*|ai-secrets(\/.*)?|agent-secrets(\/.*)?)$/;

function files() {
  try {
    return execFileSync('git', ['ls-files', '-co', '--exclude-standard'], { cwd: ROOT }).toString().split('\n').filter(Boolean);
  } catch {
    const out = [];
    const walk = (d) => { for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) {
      const rel = d ? `${d}/${e.name}` : e.name;
      if (/^(node_modules|\.git|server\/data|backups)$/.test(rel)) continue;
      if (e.isDirectory()) walk(rel); else out.push(rel);
    } };
    walk('');
    return out;
  }
}

test('keine echten Schluessel, Tokens oder privaten Schluessel im Repository', () => {
  const hits = [];
  for (const f of files()) {
    if (BINARY.test(f) || f.startsWith('node_modules/')) continue;
    let s; try { s = fs.readFileSync(path.join(ROOT, f), 'utf8'); } catch { continue; }
    for (const [name, re] of PATTERNS) {
      for (const m of s.matchAll(re)) {
        const inTest = f.startsWith('test/');
        const line = s.slice(Math.max(0, s.lastIndexOf('\n', m.index) + 1), s.indexOf('\n', m.index) === -1 ? undefined : s.indexOf('\n', m.index));
        if (inTest && (FAKE.test(m[0]) || name.startsWith('Privater') || FAKE.test(line))) continue;
        hits.push(`${f}: ${name} (${m[0].slice(0, 8)}…)`); // nie den ganzen Wert ausgeben
      }
    }
  }
  assert.deepStrictEqual(hits, []);
});

test('keine Geheimnis-Dateien versioniert (.env, Schluessel, Sitzungen, Datenbank)', () => {
  assert.deepStrictEqual(files().filter((f) => FORBIDDEN_FILES.test(f) && !f.startsWith('test/')), []);
  const ign = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8');
  for (const p of ['.env', 'backups/']) assert.ok(ign.split('\n').some((l) => l.trim() === p || l.trim() === `/${p}`), `${p} fehlt in .gitignore`);
});

test('.env.example enthaelt keine Werte fuer Schluessel oder Passwoerter', () => {
  const lines = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8').split('\n').filter((l) => /^[A-Z0-9_]+=/.test(l));
  const bad = lines.filter((l) => /^[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASS)(_HASH)?=/.test(l) && !/=\s*$/.test(l) && !/=(true|false|\d+|[a-z_-]+)$/i.test(l));
  assert.deepStrictEqual(bad.map((l) => l.split('=')[0]), []);
});
