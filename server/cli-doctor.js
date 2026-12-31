#!/usr/bin/env node
'use strict';

/**
 * cli-doctor.js – prueft eine Servnix-Installation, aendert NICHTS.
 *
 *   node server/cli-doctor.js           # lesbare Ausgabe
 *   node server/cli-doctor.js --json    # maschinenlesbar
 *   sudo node server/cli-doctor.js      # zusaetzlich Agent-Secrets und Dienste pruefen
 *
 * Ergebnis je Punkt: ok | warn | fail | info. Exit-Code 1, sobald ein Punkt "fail" ist.
 * Gibt nie Werte von Secrets aus (nur, ob sie gesetzt bzw. Platzhalter sind).
 */

const fs = require('fs');
const path = require('path');
const http = require('http');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const ENV_FILE = process.env.SERVNIX_DOCTOR_ENV_FILE || path.join(ROOT, '.env');
// .env lesen, ohne die Prozess-Umgebung zu ueberschreiben (wie die Dienste)
require('dotenv').config({ path: ENV_FILE });

const results = [];
const add = (id, status, detail) => results.push({ id, status, detail });
const mode = (f) => { try { return fs.statSync(f).mode & 0o7777; } catch { return null; } };
const oct = (m) => (m == null ? '–' : m.toString(8).padStart(4, '0'));

function checkNode() {
  const [maj, min] = process.versions.node.split('.').map(Number);
  add('node', maj > 22 || (maj === 22 && min >= 5) ? 'ok' : 'fail', `Node.js ${process.versions.node} (benoetigt >= 22.5 fuer node:sqlite)`);
  add('dependencies', fs.existsSync(path.join(ROOT, 'node_modules', 'express')) ? 'ok' : 'fail',
    fs.existsSync(path.join(ROOT, 'node_modules', 'express')) ? 'node_modules vorhanden' : 'node_modules fehlt – `npm ci --omit=dev` ausfuehren');
}

function checkEnv() {
  if (!fs.existsSync(ENV_FILE)) { add('env-file', 'warn', `${ENV_FILE} fehlt – Standardwerte aktiv (cp .env.example .env && chmod 600 .env)`); return; }
  const m = mode(ENV_FILE);
  add('env-permissions', m != null && (m & 0o077) === 0 ? 'ok' : (m & 0o007) ? 'fail' : 'warn', `.env Rechte ${oct(m)} (empfohlen 0600)`);
  const secret = process.env.SESSION_SECRET || '';
  add('session-secret', !secret ? 'warn' : /change-me/i.test(secret) || secret.length < 24 ? 'warn' : 'ok',
    !secret ? 'SESSION_SECRET nicht gesetzt' : /change-me/i.test(secret) ? 'SESSION_SECRET ist noch der Platzhalter' : secret.length < 24 ? 'SESSION_SECRET kuerzer als 24 Zeichen' : 'SESSION_SECRET gesetzt');
  const am = (process.env.AUTH_MODE || 'basic').toLowerCase();
  add('auth-mode', am === 'session' ? 'ok' : 'warn', am === 'session' ? 'AUTH_MODE=session (Konten, MFA, Rollen, Freigaben)' : `AUTH_MODE=${am} – fuer Freigaben und MFA wird session empfohlen`);
  add('ai-default', process.env.AI_ENABLED === 'true' ? 'info' : 'ok', process.env.AI_ENABLED === 'true' ? 'AI_ENABLED=true (Opt-in gesetzt)' : 'KI standardmaessig aus (nur nach ausdruecklichem Opt-in)');
}

function checkDashboardAccess() {
  try {
    const cfg = require('./lib/dashboardAccess').resolveConfig(process.env);
    if (cfg.errors.length) { add('dashboard-access', 'fail', cfg.errors.join('; ')); return cfg; }
    const where = cfg.loopbackOnly ? `nur lokal (${cfg.bind}:${cfg.port})` : `${cfg.bind}:${cfg.port}`;
    add('dashboard-access', cfg.publicAccess || cfg.allInterfaces ? 'warn' : 'ok', `Dashboard ${where}${cfg.warnings.length ? ' – ' + cfg.warnings.join(' ') : ''}`);
    return cfg;
  } catch (e) { add('dashboard-access', 'fail', `Konfiguration nicht auswertbar: ${e.message}`); return null; }
}

function checkData() {
  let dir;
  try { dir = require('./lib/dataDir').resolveDataDir(process.env); } catch (e) { add('data-dir', 'fail', e.message); return; }
  if (!fs.existsSync(dir)) { add('data-dir', 'warn', `Datenordner ${dir} existiert noch nicht (legt die Installation an)`); return dir; }
  const m = mode(dir);
  add('data-dir', (m & 0o002) ? 'fail' : 'ok', `Datenordner ${dir}, Rechte ${oct(m)}${(m & 0o002) ? ' – weltbeschreibbar!' : ''}`);
  for (const f of ['servnix.db', 'identity.json', 'sessions.json']) {
    const p = path.join(dir, f); const fm = mode(p);
    if (fm == null) continue;
    const bad = f === 'servnix.db' ? (fm & 0o007) : (fm & 0o077);
    add(`perm-${f}`, bad ? 'fail' : 'ok', `${f} Rechte ${oct(fm)}${bad ? ' – zu offen' : ''}`);
  }
  try {
    const users = Object.values(JSON.parse(fs.readFileSync(path.join(dir, 'identity.json'), 'utf8')) || {}).filter((u) => u && u.username && !u.disabled);
    const admins = users.filter((u) => u.role === 'admin');
    const noMfa = admins.filter((u) => !u.mfaEnabled).length;
    add('admin-user', admins.length ? (noMfa ? 'warn' : 'ok') : 'warn', admins.length
      ? `${admins.length} aktive(s) Admin-Konto/-Konten${noMfa ? `, ${noMfa} ohne MFA (node server/cli-user.js mfa-setup <name>)` : ', alle mit MFA'}`
      : 'kein aktives Admin-Konto – `node server/cli-user.js create admin --role admin`');
  } catch { add('admin-user', 'warn', 'kein Benutzerkonto gefunden – `node server/cli-user.js create admin --role admin`'); }
  try {
    const hb = require('./lib/guardHeartbeat').read(path.join(dir, 'guard-heartbeat.json'));
    const st = { ok: 'ok', stale: 'warn', stopped: 'warn', missing: 'warn', unreadable: 'fail', invalid: 'warn' }[hb.reason] || 'warn';
    add('agent-heartbeat', st, hb.alive ? `Agent aktiv (Heartbeat vor ${hb.ageSec} s)` : `Agent-Heartbeat: ${hb.reason}${hb.ageSec != null ? ` (vor ${hb.ageSec} s)` : ''}`);
  } catch (e) { add('agent-heartbeat', 'warn', e.message); }
  try {
    const out = execFileSync('df', ['-P', dir], { encoding: 'utf8', timeout: 5000 }).trim().split('\n').pop().split(/\s+/);
    const used = Number(String(out[4]).replace('%', ''));
    add('disk', used >= 95 ? 'fail' : used >= 85 ? 'warn' : 'ok', `Speicherplatz Datenordner: ${used} % belegt`);
  } catch { add('disk', 'info', 'Speicherplatz nicht auswertbar (df)'); }
  return dir;
}

function checkSecretsAndServices() {
  const isRoot = process.getuid && process.getuid() === 0;
  const sec = process.env.SERVNIX_AGENT_SECRETS_DIR || '/var/lib/servnix/agent-secrets';
  if (fs.existsSync(sec)) {
    const m = mode(sec);
    add('secrets-dir', (m & 0o077) ? 'fail' : 'ok', `${sec} Rechte ${oct(m)} (benoetigt 0700)`);
  } else add('secrets-dir', 'info', `${sec} existiert nicht (erst noetig, wenn KI-Keys gespeichert werden)`);
  let hasSystemd = false;
  try { execFileSync('systemctl', ['--version'], { stdio: 'ignore', timeout: 5000 }); hasSystemd = fs.existsSync('/run/systemd/system'); } catch { hasSystemd = false; }
  if (!hasSystemd) { add('services', 'info', 'systemd nicht aktiv – Dienste nicht pruefbar'); return; }
  for (const u of ['servnix-agent', 'servnix-dashboard']) {
    let state = 'unknown';
    try { state = execFileSync('systemctl', ['is-active', u], { encoding: 'utf8', timeout: 5000 }).trim(); } catch (e) { state = String((e.stdout || '')).trim() || 'inactive'; }
    const installed = fs.existsSync(`/etc/systemd/system/${u}.service`);
    add(`service-${u}`, !installed ? 'warn' : state === 'active' ? 'ok' : 'fail', installed ? `${u}: ${state}` : `${u}: nicht installiert`);
  }
  if (!isRoot) add('privileges', 'info', 'ohne root: Agent-Secrets evtl. nicht lesbar (sudo node server/cli-doctor.js)');
}

function checkHealth(cfg) {
  return new Promise((resolve) => {
    if (!cfg || cfg.errors.length) return resolve();
    const host = cfg.allInterfaces ? '127.0.0.1' : cfg.bind;
    const req = http.get({ host, port: cfg.port, path: '/api/health', timeout: 3000 }, (res) => {
      res.resume();
      add('dashboard-health', res.statusCode === 200 ? 'ok' : 'warn', `GET /api/health → ${res.statusCode}`);
      resolve();
    });
    req.on('timeout', () => { req.destroy(); });
    req.on('error', () => { add('dashboard-health', 'warn', `Dashboard auf ${host}:${cfg.port} nicht erreichbar (laeuft der Dienst?)`); resolve(); });
  });
}

async function main() {
  checkNode();
  checkEnv();
  const cfg = checkDashboardAccess();
  checkData();
  checkSecretsAndServices();
  await checkHealth(cfg);
  const failed = results.filter((r) => r.status === 'fail').length;
  const warned = results.filter((r) => r.status === 'warn').length;
  if (process.argv.includes('--json')) {
    process.stdout.write(JSON.stringify({ ok: failed === 0, failed, warned, results }, null, 2) + '\n');
  } else {
    const icon = { ok: '✓', warn: '!', fail: '✖', info: '·' };
    for (const r of results) console.log(`${icon[r.status]} ${r.id.padEnd(18)} ${r.detail}`);
    console.log(failed ? `\n✖ ${failed} Problem(e), ${warned} Warnung(en).` : `\n✓ Keine Fehler${warned ? `, ${warned} Warnung(en)` : ''}.`);
  }
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error('doctor:', e.message); process.exit(2); });
