'use strict';

/**
 * Frontend-Integritaet (Regression): app.js definierte renderFirewall zweimal;
 * die spaetere Deklaration (Scan-Karte) ueberschrieb per Hoisting die
 * Firewall-Ansicht -> TypeError "reading 'servnix'" ohne Scan-Daten und eine nie
 * gerenderte Port-Liste. Diese Tests verhindern doppelte Top-Level-Namen in den
 * Browser-Skripten (die sich ein globaler Scope teilt) und pruefen den
 * Leerzustand ohne Scan.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const SCRIPTS = ['public/app.js', 'public/login.js'].map((f) => path.join(ROOT, f));

function topLevelNames(src) {
  const names = [];
  for (const m of src.matchAll(/^(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(/gm)) names.push(m[1]);
  for (const m of src.matchAll(/^(?:const|let|var|class)\s+([A-Za-z0-9_$]+)/gm)) names.push(m[1]);
  return names;
}

test('Browser-Skripte sind syntaktisch gueltig', () => {
  for (const f of SCRIPTS) assert.doesNotThrow(() => new vm.Script(fs.readFileSync(f, 'utf8'), { filename: f }), f);
});

test('Keine doppelten Top-Level-Funktionen oder -Variablen (sonst ueberschreibt eine die andere)', () => {
  for (const f of SCRIPTS) {
    const names = topLevelNames(fs.readFileSync(f, 'utf8'));
    const dup = names.filter((n, i) => names.indexOf(n) !== i);
    assert.deepStrictEqual([...new Set(dup)], [], `${path.basename(f)}: ${dup.join(', ')}`);
  }
});

test('Firewall-Ansicht und Scan-Karte haben getrennte Funktionen; Scan-Karte hat einen Leerzustand', () => {
  const src = fs.readFileSync(SCRIPTS[0], 'utf8');
  assert.match(src, /^function renderFirewall\(\) \{/m, 'Firewall-Ansicht (Port-Liste)');
  assert.match(src, /^function renderFirewallCard\(fw\) \{\n[^\n]*\n\s+if \(!fw \|\| typeof fw !== 'object'\)/m, 'Scan-Karte mit Leerzustand');
  assert.doesNotMatch(src, /renderFirewall\(result\.firewall\)/);
  assert.match(src, /noScanYet: 'Noch kein Scan vorhanden/);
  assert.match(src, /noScanYet: 'No scan yet/);
});

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-scanstatus-'));
let child;
after(() => { try { child.kill('SIGTERM'); } catch { /* egal */ } fs.rmSync(DATA, { recursive: true, force: true }); });

test('GET /api/scan/status: ohne Scan 200 { available:false } – kein 404 fuer den Leerzustand', async (t) => {
  const latest = path.join(ROOT, 'server', 'data', 'latest-scan.json');
  if (fs.existsSync(latest)) { t.skip('lokaler Scan vorhanden (server/data/latest-scan.json) – Leerzustand hier nicht pruefbar'); return; }
  const port = 46900 + (process.pid % 300);
  child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', SERVNIX_DATA_DIR: DATA, AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '' }, stdio: 'ignore' });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) { try { await fetch(base + '/api/health'); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const r = await fetch(base + '/api/scan/status');
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(await r.json(), { available: false, timestamp: null });
  assert.strictEqual((await fetch(base + '/api/scan/latest')).status, 404, 'bisheriger Vertrag von /api/scan/latest bleibt');
});
