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

test('KI-Aktionen sind echte Button-Aktionen und zeigen Agentenfehler an', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const src = fs.readFileSync(SCRIPTS[0], 'utf8');
  assert.match(html, /<button type="button"[^>]*id="aiFetchModels"/, 'Modelle abrufen darf das Formular nicht absenden');
  assert.match(html, /<button type="button"[^>]*id="aiTest"/, 'Verbindung testen darf das Formular nicht absenden');
  assert.match(src, /const requestId = r\.json && r\.json\.requestId/, 'Request-ID wird vor dem Polling geprueft');
  assert.match(src, /catch \(err\) \{\n\s+aiHint\(t\('aiError'/, 'Netzwerkfehler werden sichtbar angezeigt');
});

test('ChatGPT-OAuth startet nur auf dem registrierten 127.0.0.1-Callback-Host', () => {
  const src = fs.readFileSync(SCRIPTS[0], 'utf8');
  const match = src.match(/function isLoopbackDashboard\(\) \{[\s\S]*?\n\}/);
  assert.ok(match, 'Loopback-Pruefung fehlt');
  assert.match(match[0], /host === '127\.0\.0\.1'/);
  const withoutComments = match[0].replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(withoutComments, /localhost|::1/, 'abweichende Hostnamen duerfen keinen OAuth-Flow starten');
});

test('Befehlsleiste nutzt nur den festen Command-Center-Katalog und keine alte Schreib-API', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const src = fs.readFileSync(SCRIPTS[0], 'utf8');
  assert.match(html, /id="commandCenterDialog"/);
  assert.match(html, /id="commandCenterSearchWrap"/);
  assert.match(html, /data-fw-command="firewall-public-add" data-fw-proto="tcp"/);
  assert.match(html, /data-fw-command="firewall-public-add" data-fw-proto="udp"/);
  assert.match(html, /data-fw-command="firewall-internal-add"/);
  assert.match(html, /id="fwPortProto"/);
  assert.match(html, /id="fwProfileButtons"/, 'Firewall-Profile muessen sichtbar angeboten werden');
  assert.match(html, /id="fwRecentActions"/, 'Firewall-Aktivitaet braucht einen sichtbaren Statusbereich');
  assert.match(html, /id="netInterfaces"/, 'Netzwerkkarten brauchen eine eigene Live-Uebersicht');
  assert.match(html, /data-i18n="nicTitle"/);
  assert.match(html, /data-i18n="dlSpeed">Download/);
  assert.match(html, /data-i18n="ulSpeed">Upload/);
  assert.match(src, /\/api\/v1\/command-center\/catalog/);
  assert.match(src, /\/api\/v1\/command-center\/execute/);
  assert.match(src, /const FW_PROFILES = Object\.freeze/);
  assert.match(src, /fwProfileDnsWarn/);
  assert.match(src, /function renderFirewallControlStatus\(\)/);
  assert.match(src, /function prepareProfileRule\(proto, port\)/);
  assert.match(src, /function renderInterfaceRates\(tp\)/);
  assert.match(src, /renderInterfaceRates\(tp\)/);
  assert.doesNotMatch(src, /tp\.available \? 'eth'/, 'kein erfundener Interface-Name als Fallback');
  assert.match(src, /honeypot-enable/);
  assert.match(src, /const direct = Boolean\(commandId\)/, 'direkte Aktionen duerfen mobil nicht von der Befehlsliste verdeckt werden');
  assert.doesNotMatch(src, /method:\s*'POST'[\s\S]{0,180}\/api\/firewall\/ports/);
  assert.doesNotMatch(src, /child_process|exec\s*\(/, 'Browser darf keine Shell ausfuehren');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  assert.match(css, /\.command-dialog[^\n]*overflow-y:\s*auto/, 'Befehlsdialog muss mobil scrollen koennen');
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
