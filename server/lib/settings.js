'use strict';

/**
 * settings.js - persistenter Einstellungs-Speicher, den Dashboard UND Guard
 * lesen. Gespeichert wird in data/settings.json; beim Laden werden die Werte
 * in process.env gespiegelt, damit die bestehenden Module (die process.env.X
 * lesen) sie ohne Umbau uebernehmen.
 *
 * .env bleibt die Basis; gespeicherte Einstellungen ueberschreiben sie zur
 * Laufzeit. So kann man ueber das Dashboard konfigurieren, ohne .env von Hand
 * zu editieren - und nichts wird vorgetaeuscht: jede Einstellung landet 1:1 in
 * der Variable, die der jeweilige Schutz wirklich auswertet.
 */

const fs = require('fs');
const path = require('path');
const net = require('net');

const DATA_DIR = path.join(__dirname, '..', 'data');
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
  const tmp = `${SETTINGS_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2));
  fs.renameSync(tmp, SETTINGS_FILE);
}

/** Gespeicherte Werte in process.env spiegeln (nur bekannte Schluessel). */
function applyToEnv(obj) {
  const data = obj || load();
  for (const key of Object.keys(SCHEMA)) {
    if (Object.prototype.hasOwnProperty.call(data, key) && data[key] !== null && data[key] !== undefined) {
      process.env[key] = String(data[key]);
    }
  }
  return data;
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

/** Aktueller effektiver Zustand (env-Wert gewinnt, da applyToEnv gelaufen ist). */
function effective() {
  const out = {};
  for (const [key, spec] of Object.entries(SCHEMA)) {
    out[key] = { value: process.env[key] ?? '', ...spec };
  }
  return out;
}

// Beim Laden des Moduls sofort anwenden, damit Dashboard und Guard die
// gespeicherten Einstellungen uebernehmen.
applyToEnv();

module.exports = { SCHEMA, load, save, applyToEnv, update, effective };
