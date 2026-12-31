'use strict';

/**
 * shield.js - "Servnix Shield": automatischer Lockdown bei DDoS/Ueberlast.
 *
 * Der eigentliche nftables-Eingriff passiert im Script scripts/servnix-firewall.sh
 * (lockdown/unlock) - dieses Modul ist nur die Steuerung/Statusabfrage:
 *   - getState()  : liest die vom Script geschriebene State-Datei (kein root noetig)
 *   - engage()    : loest einen Lockdown aus (als root direkt, sonst via sudo)
 *   - disengage() : hebt den Lockdown wieder auf
 *
 * Wichtig fuer Ehrlichkeit/Selbstschutz: Im Lockdown bleiben Loopback, bereits
 * bestehende Verbindungen und die Management-Allowlist (SHIELD_ALLOW bzw.
 * GUARD_ALLOWLIST) erreichbar - alles andere wird verworfen. Ohne Allowlist
 * wird KEIN automatischer Lockdown ausgeloest (Selbstaussperr-Schutz).
 */

const fs = require('fs');
const path = require('path');
const { run } = require('./exec');
const allowlistLib = require('./allowlist');

const DATA_DIR = require('./dataDir').resolveDataDir();
const STATE_FILE = path.join(DATA_DIR, 'shield-state.json');
const SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'servnix-firewall.sh');

/** Management-Allowlist: SHIELD_ALLOW hat Vorrang, sonst GUARD_ALLOWLIST. */
function allowlist() {
  return allowlistLib.shieldList();
}

function getState() {
  const allow = allowlist();
  try {
    const s = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    return {
      active: Boolean(s.active),
      since: s.since || null,
      source: s.source || null,
      reason: s.reason || null,
      allowlist: allow,
      allowlistConfigured: allow.length > 0,
    };
  } catch {
    return { active: false, since: null, source: null, reason: null, allowlist: allow, allowlistConfigured: allow.length > 0 };
  }
}

function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

/** Fuehrt eine Firewall-Aktion aus - als root direkt, sonst ueber sudo. */
async function runAction(args) {
  if (isRoot()) return run(SCRIPT, args, { timeout: 30000 });
  return run('sudo', [SCRIPT, ...args], { timeout: 30000 });
}

/**
 * Lockdown aktivieren. reason/source landen in der State-Datei und im Event-Log.
 * Gibt zurueck, ob der nft-Eingriff tatsaechlich geklappt hat (kein Vortaeuschen).
 */
async function engage(reason = 'Manuell ausgeloest', source = 'manual') {
  // nft braucht exakte IPs oder CIDR - Praefixe wie "203.0.113." werden
  // darum fuer die Lockdown-Regel in CIDR uebersetzt.
  const allow = allowlistLib.shieldNftList().join(',');
  const res = await runAction(['lockdown', allow, source, reason]);
  return { ok: res.ok, stdout: res.stdout, stderr: res.stderr || res.error || '' };
}

async function disengage(source = 'manual') {
  const res = await runAction(['unlock', source]);
  return { ok: res.ok, stdout: res.stdout, stderr: res.stderr || res.error || '' };
}

module.exports = { getState, engage, disengage, allowlist };
