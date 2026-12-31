'use strict';

/**
 * Datenordner: EINE zentrale Aufloesung (server/lib/dataDir.js) fuer alle
 * Scan-, Status-, Datenbank-, Settings-, KI-, Blocklisten- und sonstigen
 * Persistenzdateien.
 *
 *  1. resolveDataDir(): Standardpfad und benutzerdefinierter SERVNIX_DATA_DIR
 *  2. kein Modul bestimmt den Datenordner selbst (keine fest codierten
 *     server/data-Pfade, kein direktes Lesen von SERVNIX_DATA_DIR)
 *  3. Standardpfad: alle Module zeigen auf <Repository>/server/data
 *  4. benutzerdefinierter Pfad: Settings, Datenbank, Blocklisten/Ereignisse,
 *     KI-Konfiguration/-Status, Identitaet, Firewall-Status/-Queue und
 *     Heartbeat landen nur dort
 *  5. echter Scan ueber das Dashboard (POST /api/scan) landet nur dort
 *  6. server/data bleibt dabei unveraendert (Name, Groesse, mtime, SHA-256)
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { test, before, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const SERVER = path.join(ROOT, 'server');
const DEFAULT_DIR = path.join(SERVER, 'data');
const { resolveDataDir, DEFAULT_DATA_DIR } = require('../server/lib/dataDir');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-datadir-'));
const CUSTOM = path.join(TMP, 'daten');
const PORT = 49100 + (process.pid % 300);
let child = null;

// Abbild des Standardordners: Name, Groesse, mtime, Inhalt-Hash. Fehlt er,
// ist das Abbild leer – dann darf er auch hinterher nicht entstehen.
function snapshot(dir) {
  if (!fs.existsSync(dir)) return { exists: false, files: {} };
  const files = {};
  const walk = (d, rel) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name); const r = path.join(rel, ent.name);
      const st = fs.lstatSync(p);
      if (ent.isDirectory()) { files[r + '/'] = { mode: st.mode }; walk(p, r); continue; }
      const hash = ent.isFile() ? crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex') : null;
      files[r] = { size: st.size, mtimeMs: st.mtimeMs, mode: st.mode, hash };
    }
  };
  walk(dir, '');
  return { exists: true, files };
}
let before0;

before(() => { before0 = snapshot(DEFAULT_DIR); });
after(() => {
  if (child) { try { child.kill('SIGTERM'); } catch { /* egal */ } }
  fs.rmSync(TMP, { recursive: true, force: true });
});

// Kindprozess mit genau dieser Umgebung (Module loesen den Ordner beim Laden
// auf, deshalb nicht im Testprozess selbst). Ausgabe: eine JSON-Zeile.
function runChild(code, env) {
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', code], {
    cwd: ROOT, env, encoding: 'utf8', timeout: 30000,
  });
  const line = out.trim().split('\n').filter((l) => l.startsWith('{')).pop();
  return JSON.parse(line);
}
function baseEnv(extra) {
  const env = { ...process.env, ...extra };
  delete env.SERVNIX_DATA_DIR;
  delete env.SERVNIX_ENV_FILES;
  return { ...env, ...extra };
}

// Gemeinsamer Kindcode: alle Pfade, die die Module tatsaechlich benutzen.
const PATHS_CODE = `
  const p = require('path');
  const L = (m) => require(p.join(${JSON.stringify(SERVER)}, 'lib', m));
  const dirOf = (f) => p.dirname(f);
  const r = {
    central: L('dataDir').resolveDataDir(),
    settings: dirOf(L('settings').SETTINGS_FILE),
    db: dirOf(L('db').DB_FILE),
    dbDataDir: L('db').DATA_DIR,
    firewallStatus: dirOf(L('firewallStatus').STATUS_FILE),
    fwQueue: dirOf(L('fwCommandQueue').QUEUE_FILE),
    heartbeat: dirOf(L('guardHeartbeat').HEARTBEAT_FILE),
    identityUsers: dirOf(L('identity').USERS_FILE),
    identitySessions: dirOf(L('identity').SESS_FILE),
    aiFs: L('ai/fsSecure').dataDir(),
    aiConfig: dirOf(L('ai/configStore')._filePath()),
    aiState: dirOf(L('ai/stateStore')._filePath()),
  };
`;

test('resolveDataDir: Standardpfad ist <Repository>/server/data', () => {
  assert.strictEqual(DEFAULT_DATA_DIR, DEFAULT_DIR);
  assert.strictEqual(resolveDataDir({}), DEFAULT_DIR);
  assert.strictEqual(resolveDataDir({ SERVNIX_DATA_DIR: '' }), DEFAULT_DIR);
  assert.strictEqual(resolveDataDir({ SERVNIX_DATA_DIR: '   ' }), DEFAULT_DIR);
  assert.strictEqual(resolveDataDir(null), DEFAULT_DIR);
});

test('resolveDataDir: benutzerdefinierter SERVNIX_DATA_DIR (absolut, getrimmt, relativ zum cwd)', () => {
  assert.strictEqual(resolveDataDir({ SERVNIX_DATA_DIR: CUSTOM }), CUSTOM);
  assert.strictEqual(resolveDataDir({ SERVNIX_DATA_DIR: `  ${CUSTOM}/  ` }), CUSTOM);
  assert.strictEqual(resolveDataDir({ SERVNIX_DATA_DIR: 'rel/daten' }), path.resolve('rel/daten'));
});

test('kein Modul bestimmt den Datenordner selbst (keine fest codierten server/data-Pfade)', () => {
  const offenders = [];
  const walk = (d) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) { if (!['node_modules', 'data', 'public'].includes(ent.name)) walk(p); continue; }
      if (!/\.(c?js)$/.test(ent.name) || p === path.join(SERVER, 'lib', 'dataDir.js')) continue;
      fs.readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
        const code = line.replace(/\/\/.*$/, '');
        if (/^\s*\*/.test(line)) return; // Kommentarblock
        if (/__dirname[^\n]*['"`](\.\.\/)*data['"`]/.test(code) || /['"`][^'"`]*server\/data/.test(code) ||
            /process\.env\.SERVNIX_DATA_DIR|env\.SERVNIX_DATA_DIR|\['SERVNIX_DATA_DIR'\]/.test(code)) {
          offenders.push(`${path.relative(ROOT, p)}:${i + 1}: ${line.trim()}`);
        }
      });
    }
  };
  walk(SERVER);
  assert.deepStrictEqual(offenders, [], 'Datenordner nur ueber server/lib/dataDir.js aufloesen');
});

test('Installationsskripte nutzen denselben Datenordner (SERVNIX_DATA_DIR, sonst .env, sonst server/data)', () => {
  for (const f of ['scripts/servnix-services.sh', 'scripts/servnix-firewall.sh']) {
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.match(src, /servnix_data_dir\(\)/, f);
    const lines = src.split('\n').filter((l) => /server\/data/.test(l) && !/^\s*#/.test(l));
    // einzige erlaubte Stelle: der Standard-Fallback in servnix_data_dir()
    assert.deepStrictEqual(lines.map((l) => l.trim()), ['if [ -z "$v" ]; then v="$repo/server/data"; fi'], f);
  }
  // Verhalten der Shell-Funktion: Umgebung > .env > Standard, relativ zum Repository
  const fn = fs.readFileSync(path.join(ROOT, 'scripts/servnix-services.sh'), 'utf8').match(/servnix_data_dir\(\) \{[\s\S]*?\n\}/)[0];
  const repo = path.join(TMP, 'repo'); fs.mkdirSync(repo, { recursive: true });
  const sh = (env) => execFileSync('bash', ['-c', `${fn}\nservnix_data_dir "$1"`, 'x', repo], { env: { PATH: process.env.PATH, ...env }, encoding: 'utf8' }).trim();
  assert.strictEqual(sh({}), path.join(repo, 'server/data'));
  assert.strictEqual(sh({ SERVNIX_DATA_DIR: CUSTOM }), CUSTOM);
  fs.writeFileSync(path.join(repo, '.env'), `PORT=3000\nexport SERVNIX_DATA_DIR="${CUSTOM}"\n`);
  assert.strictEqual(sh({}), CUSTOM);
  fs.writeFileSync(path.join(repo, '.env'), 'SERVNIX_DATA_DIR=var/daten\n');
  assert.strictEqual(sh({}), path.join(repo, 'var/daten'));
  assert.strictEqual(sh({ SERVNIX_DATA_DIR: '/env/gewinnt' }), '/env/gewinnt');
});

test('Standardpfad: ohne SERVNIX_DATA_DIR zeigen alle Module auf server/data (nur lesen, nichts schreiben)', () => {
  const r = runChild(`${PATHS_CODE} console.log(JSON.stringify(r));`, baseEnv({ SERVNIX_ENV_FILES: path.join(TMP, 'keine.env') }));
  for (const [k, v] of Object.entries(r)) assert.strictEqual(v, DEFAULT_DIR, `${k} -> ${v}`);
});

test('benutzerdefinierter Pfad: Settings, DB, Blockliste, KI, Identitaet, Firewall, Heartbeat nur in SERVNIX_DATA_DIR', () => {
  fs.mkdirSync(CUSTOM, { recursive: true, mode: 0o2775 });
  const env = baseEnv({ SERVNIX_DATA_DIR: CUSTOM, SERVNIX_ENV_FILES: path.join(TMP, 'keine.env') });
  const r = runChild(`${PATHS_CODE}
    const settings = L('settings'); settings.save({ ...settings.load(), SCAN_INTERVAL_MINUTES: '61' });
    L('db').get().insertEvent({ eventId: 'dd-1', timestamp: new Date().toISOString(), serverId: 'test', source: 'test', type: 'test', severity: 'low', confidence: 0.5, evidence: '[]', recommendedActions: '[]', prevHash: null, hash: 'h' });
    L('blocklist').logEvent({ type: 'data-dir-test' });
    const cs = L('ai/configStore'); cs.save(cs.load());
    L('ai/stateStore').recordSchedule({ ok: true, reason: 'test' });
    L('identity').createUser({ username: 'datadir', password: 'Lang-genug-1234', role: 'readonly' });
    L('firewallStatus').write({ active: false });
    L('fwCommandQueue').enqueue('allow-port', '8443');
    L('guardHeartbeat').beat(60);
    r.files = require('fs').readdirSync(r.central).sort();
    console.log(JSON.stringify(r));
  `, env);
  const files = r.files; delete r.files;
  for (const [k, v] of Object.entries(r)) assert.strictEqual(v, CUSTOM, `${k} -> ${v}`);
  for (const f of ['settings.json', 'servnix.db', 'security-events.log', 'identity.json', 'firewall-status.json', 'fw-commands.json', 'guard-heartbeat.json']) {
    assert.ok(files.includes(f), `${f} fehlt in SERVNIX_DATA_DIR (vorhanden: ${files.join(', ')})`);
  }
  const cs = require('../server/lib/ai/configStore'); const ss = require('../server/lib/ai/stateStore');
  assert.ok(files.includes(cs.FILE_NAME), `KI-Konfiguration ${cs.FILE_NAME} fehlt`);
  assert.ok(files.includes(ss.FILE_NAME), `KI-Status ${ss.FILE_NAME} fehlt`);
});

test('Scan ueber das Dashboard wird nur in SERVNIX_DATA_DIR gespeichert', async () => {
  const scanDir = path.join(TMP, 'scan-daten');
  child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT,
    env: { ...baseEnv({}), PORT: String(PORT), HOST: '127.0.0.1', SERVNIX_DATA_DIR: scanDir, SERVNIX_ENV_FILES: path.join(TMP, 'keine.env'), AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', RATE_LIMIT_MAX_REQUESTS: '100000' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = ''; child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  const base = `http://127.0.0.1:${PORT}`;
  let up = false;
  for (let i = 0; i < 100 && !up; i++) { try { up = (await fetch(`${base}/api/health`)).ok; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  assert.ok(up, `Dashboard nicht gestartet:\n${out.slice(-1500)}`);
  assert.deepStrictEqual(await (await fetch(`${base}/api/scan/status`)).json(), { available: false, timestamp: null });
  const res = await fetch(`${base}/api/scan`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.strictEqual(res.status, 200, out.slice(-1500));
  const st = await (await fetch(`${base}/api/scan/status`)).json();
  assert.strictEqual(st.available, true);
  const saved = JSON.parse(fs.readFileSync(path.join(scanDir, 'latest-scan.json'), 'utf8'));
  assert.strictEqual(saved.timestamp, st.timestamp);
  child.kill('SIGTERM'); child = null;
});

test('server/data bleibt unveraendert (Name, Groesse, mtime, Rechte, SHA-256)', () => {
  assert.deepStrictEqual(snapshot(DEFAULT_DIR), before0);
});
