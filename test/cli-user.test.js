'use strict';

/**
 * cli-user.js mit umgeleiteter Eingabe (Automatisierung/Installation): legt den
 * Benutzer an; bei unvollstaendiger Eingabe Fehler mit Exit-Code 1 statt stillem
 * Beenden; Passwoerter erscheinen nie in der Ausgabe.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-cliuser-'));
after(() => fs.rmSync(DATA, { recursive: true, force: true }));
const run = (args, input) => spawnSync(process.execPath, ['--no-warnings', 'server/cli-user.js', ...args], { cwd: ROOT, input, encoding: 'utf8', env: { ...process.env, SERVNIX_DATA_DIR: DATA } });

test('create mit umgeleiteter Eingabe legt den Benutzer an, ohne das Passwort auszugeben', () => {
  const pw = 'Piped-Install-Pass-2026!';
  const r = run(['create', 'admin', '--role', 'admin'], `${pw}\n${pw}\n`);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.stdout, /Benutzer "admin" \(admin\) angelegt/);
  assert.ok(!(r.stdout + r.stderr).includes(pw), 'Passwort in der Ausgabe');
  assert.match(run(['list']).stdout, /admin\tadmin/);
});

test('unvollstaendige Eingabe -> Exit-Code 1 mit Meldung, kein Benutzer', () => {
  const r = run(['create', 'bob', '--role', 'readonly'], 'nur-eine-zeile\n');
  assert.strictEqual(r.status, 1);
  assert.match(r.stderr, /Eingabe beendet/);
  assert.ok(!/bob/.test(run(['list']).stdout));
  const r2 = run(['create', 'carol', '--role', 'readonly'], 'Eins-Zwei-Drei-4567!\nAnders-Zwei-Drei-4567!\n');
  assert.strictEqual(r2.status, 1);
});
