'use strict';

/**
 * settings.js - persistenter Einstellungs-Speicher, den Dashboard UND Guard
 * lesen. Gespeichert wird in <Datenordner>/settings.json (zentral aufgeloest
 * ueber lib/dataDir.js: SERVNIX_DATA_DIR, sonst server/data); beim Laden werden die Werte in process.env gespiegelt,
 * damit die bestehenden Module (die process.env.X lesen) sie ohne Umbau
 * uebernehmen.
 *
 * PRIORITAET (eindeutig, hoechste zuerst):
 *   1. Umgebung des Prozesses beim Start – systemd Environment=, Shell und .env
 *      (dotenv). Ein so gesetzter Schluessel ist "gesperrt": settings.json wird
 *      fuer ihn ignoriert, und das Dashboard kann ihn nicht aendern (update()
 *      lehnt ab). Widerspricht settings.json, meldet der Start das einmalig
 *      (nur Schluesselnamen, keine Werte).
 *   2. settings.json – nur fuer Schluessel, die die Umgebung NICHT setzt
 *      (ueber das Dashboard gespeichert).
 *   3. Standardwerte der jeweiligen Module.
 * Nur die Schluessel aus SCHEMA werden je angewendet; KI-Provider-, Auth- und
 * Secret-Variablen stehen bewusst NICHT im SCHEMA und koennen hierueber weder
 * gesetzt noch ueberschrieben werden.
 */

const fs = require('fs');
const path = require('path');
const net = require('net');

const DATA_DIR = require('./dataDir').resolveDataDir();
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');

/**
 * Whitelist konfigurierbarer Schluessel. type: bool|int|string|iplist.
 * liveInDashboard: wirkt sofort im Dashboard-Prozess.
 * needsGuardRestart / needsRestart: Hinweis fuer die UI (ehrlich).
 */
const SCHEMA = {
  PROTECTION_MODE: { type: 'enum', values: ['monitor', 'recommend', 'safe_auto', 'full_auto', 'emergency'], liveInDashboard: true, group: 'engine' },
  HONEYPOT_ENABLE: { type: 'bool', liveInDashboard: false, needsRestart: false, group: 'honeypot' },
  HONEYPOT_PORT: { type: 'int', min: 1, max: 65535, needsRestart: true, group: 'honeypot' },
  SHIELD_AUTO: { type: 'bool', needsGuardRestart: true, group: 'shield' },
  GUARD_ALLOWLIST: { type: 'iplist', liveInDashboard: true, group: 'allowlist' },
  USB_LOCKDOWN: { type: 'bool', needsGuardRestart: true, group: 'usb' },
  USB_LOCKDOWN_ALL: { type: 'bool', needsGuardRestart: true, group: 'usb' },
  USB_ALLOW: { type: 'string', needsGuardRestart: true, group: 'usb' },
  AUTO_UPDATE: { type: 'bool', needsRestart: false, group: 'update' },
  AUTO_UPDATE_RESTART: { type: 'bool', needsRestart: false, group: 'update' },
  WEBGUARD_ENABLE: { type: 'bool', needsGuardRestart: true, group: 'guard' },
  GUARD_ENABLE_USB_MONITOR: { type: 'bool', needsGuardRestart: true, group: 'guard' },
  GUARD_INVALID_USER_MAX: { type: 'int', min: 1, max: 100, needsGuardRestart: true, group: 'guard' },
  DASHBOARD_MAX_LOGIN_FAILURES: { type: 'int', min: 1, max: 100, needsRestart: true, group: 'dashboard' },
  DASHBOARD_LOGIN_WINDOW_MINUTES: { type: 'int', min: 1, max: 1440, needsRestart: true, group: 'dashboard' },
  RATE_LIMIT_MAX_REQUESTS: { type: 'int', min: 10, max: 100000, needsRestart: true, group: 'dashboard' },
  RATE_LIMIT_WINDOW_SECONDS: { type: 'int', min: 1, max: 3600, needsRestart: true, group: 'dashboard' },
};

function load() {
  try {
    return JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8')) || {};
  } catch {
    return {};
  }
}

function save(obj) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${SETTINGS_FILE}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  fs.renameSync(tmp, SETTINGS_FILE);
}

/**
 * Schluessel, die die Umgebung setzt: process.env beim Laden dieses Moduls
 * UND die .env-Datei(en) – unabhaengig davon, ob dotenv schon gelaufen ist.
 */
function envFileKeys() {
  const keys = new Set();
  const explicit = String(process.env.SERVNIX_ENV_FILES || '').split(',').map((x) => x.trim()).filter(Boolean);
  const files = new Set(explicit.length ? explicit : [path.resolve(process.cwd(), '.env'), path.join(__dirname, '..', '..', '.env')]);
  for (const f of files) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    for (const line of text.split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line);
      if (m) keys.add(m[1]);
    }
  }
  return keys;
}

const ENV_LOCKED = (() => {
  const fromFile = envFileKeys();
  const locked = new Set();
  for (const key of Object.keys(SCHEMA)) {
    if (process.env[key] !== undefined || fromFile.has(key)) locked.add(key);
  }
  return locked;
})();

function isLocked(key) { return ENV_LOCKED.has(key); }

/**
 * Gespeicherte Werte in process.env spiegeln – nur bekannte Schluessel und
 * nie fuer Schluessel, die die Umgebung setzt. -> { data, ignored }
 */
function applyToEnv(obj) {
  const data = obj || load();
  const ignored = [];
  for (const key of Object.keys(SCHEMA)) {
    if (!Object.prototype.hasOwnProperty.call(data, key) || data[key] === null || data[key] === undefined) continue;
    if (ENV_LOCKED.has(key)) {
      if (process.env[key] !== undefined && String(process.env[key]) !== String(data[key])) ignored.push(key);
      continue;
    }
    process.env[key] = String(data[key]);
  }
  return { data, ignored };
}

function coerce(key, value) {
  const spec = SCHEMA[key];
  if (!spec) return { ok: false, error: `Unbekannte Einstellung: ${key}` };
  if (spec.type === 'bool') {
    const v = value === true || value === 'true' || value === 1 || value === '1';
    return { ok: true, value: v ? 'true' : 'false' };
  }
  if (spec.type === 'int') {
    const n = Math.trunc(Number(value));
    if (!Number.isFinite(n)) return { ok: false, error: `${key}: Zahl erwartet` };
    if (spec.min != null && n < spec.min) return { ok: false, error: `${key}: min ${spec.min}` };
    if (spec.max != null && n > spec.max) return { ok: false, error: `${key}: max ${spec.max}` };
    return { ok: true, value: String(n) };
  }
  if (spec.type === 'enum') {
    const v = String(value);
    if (!spec.values.includes(v)) return { ok: false, error: `${key}: erlaubt ${spec.values.join('/')}` };
    return { ok: true, value: v };
  }
  if (spec.type === 'iplist') {
    const parts = String(value || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const ok = parts.every((p) => {
      if (net.isIP(p)) return true;
      const slash = p.lastIndexOf('/');
      if (slash > 0) {
        const base = p.slice(0, slash);
        const bits = Number(p.slice(slash + 1));
        const version = net.isIP(base);
        return version === 4 ? Number.isInteger(bits) && bits >= 0 && bits <= 32
          : version === 6 ? Number.isInteger(bits) && bits >= 0 && bits <= 128
            : false;
      }
      // IPv4-Praefixe und DDNS-Namen bleiben unterstützt.
      return /^(\d{1,3}\.){1,3}$/.test(p) || /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(p);
    });
    if (!ok) return { ok: false, error: `${key}: ungueltige IP/CIDR/Praefix-Liste` };
    return { ok: true, value: parts.join(',') };
  }
  // string
  return { ok: true, value: String(value == null ? '' : value) };
}

/** Mehrere Einstellungen setzen. Gibt gespeicherte Werte + Neustart-Hinweise. */
function update(patch) {
  const current = load();
  const errors = [];
  const restart = { dashboard: false, guard: false };
  for (const [key, val] of Object.entries(patch || {})) {
    if (ENV_LOCKED.has(key)) {
      errors.push(`${key}: wird von der Server-Umgebung (.env/systemd) gesetzt und ist hier gesperrt`);
      continue;
    }
    const c = coerce(key, val);
    if (!c.ok) {
      errors.push(c.error);
      continue;
    }
    current[key] = c.value;
    const spec = SCHEMA[key];
    if (spec.needsRestart) restart.dashboard = true;
    if (spec.needsGuardRestart) restart.guard = true;
  }
  if (errors.length) return { ok: false, errors };
  save(current);
  applyToEnv(current);
  return { ok: true, saved: current, restart };
}

/** Aktueller effektiver Zustand inkl. Quelle (environment | settings | default). */
function effective() {
  const saved = load();
  const out = {};
  for (const [key, spec] of Object.entries(SCHEMA)) {
    const locked = ENV_LOCKED.has(key);
    const source = locked ? 'environment' : (Object.prototype.hasOwnProperty.call(saved, key) && saved[key] !== null && saved[key] !== undefined ? 'settings' : 'default');
    out[key] = { value: process.env[key] ?? '', ...spec, source, locked };
  }
  return out;
}

// Beim Laden des Moduls sofort anwenden, damit Dashboard und Guard die
// gespeicherten Einstellungen uebernehmen – mit Umgebung als Vorrang.
{
  const { ignored } = applyToEnv();
  if (ignored.length) {
    console.warn(`⚠️  settings.json: Werte fuer ${ignored.join(', ')} werden ignoriert – die Server-Umgebung (.env/systemd) hat Vorrang.`);
  }
}

module.exports = { SCHEMA, load, save, applyToEnv, update, effective, isLocked, SETTINGS_FILE, _envLocked: () => [...ENV_LOCKED] };
