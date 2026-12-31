'use strict';

/**
 * guardHeartbeat.js - kleiner Lebenszeichen-Mechanismus fuer den Servnix Guard
 * (den root-Dienst, der SSH-Bruteforce, komische Benutzernamen, Web-Angriffe,
 * USB-Geraete und den Auto-Lockdown ueberwacht).
 *
 * Der Guard schreibt bei jedem Durchlauf einen Zeitstempel. Das Dashboard liest
 * ihn und weiss so EHRLICH, ob der Guard wirklich laeuft - statt einen Schutz
 * als aktiv anzuzeigen, der in Wahrheit gar nicht gestartet ist.
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = require('./dataDir').resolveDataDir();
const HEARTBEAT_FILE = path.join(DATA_DIR, 'guard-heartbeat.json');

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

/** Vom Guard bei jedem Durchlauf aufgerufen. */
function beat(intervalSeconds) {
  try {
    ensureDir();
    fs.writeFileSync(
      HEARTBEAT_FILE,
      JSON.stringify({ at: new Date().toISOString(), pid: process.pid, intervalSeconds: intervalSeconds || 60 })
    );
  } catch {
    /* Heartbeat darf den Guard nie abstuerzen lassen */
  }
}

/**
 * Vom Dashboard gelesen. alive=true, wenn der letzte Heartbeat frisch genug ist
 * (zweieinhalb Intervalle Toleranz).
 */
function read(file = HEARTBEAT_FILE, now = Date.now()) {
  // reason: ok | stale (zu alt) | missing (nie geschrieben) | unreadable (Rechte/IO) | invalid (kaputt)
  const none = (reason) => ({ alive: false, at: null, pid: null, ageSec: null, intervalSeconds: null, reason });
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (e) { return none(e && e.code === 'ENOENT' ? 'missing' : 'unreadable'); }
  let hb;
  try { hb = JSON.parse(raw); } catch { return none('invalid'); }
  const at = new Date(hb && hb.at).getTime();
  if (!Number.isFinite(at)) return none('invalid');
  if (hb.stopped === true) {
    // sauber beendet (systemctl stop / Signal): sofort "ausgefallen", nicht erst nach Ablauf
    return { alive: false, at: hb.at, pid: hb.pid || null, ageSec: Math.round((now - at) / 1000), intervalSeconds: Number(hb.intervalSeconds) || 60, reason: 'stopped' };
  }
  const ageSec = (now - at) / 1000;
  const interval = Number(hb.intervalSeconds) || 60;
  const alive = ageSec <= interval * 2.5 && ageSec > -300; // Zeit in der Zukunft = verdaechtig, nicht "lebendig"
  return {
    alive,
    at: hb.at,
    pid: hb.pid || null,
    ageSec: Math.round(ageSec),
    intervalSeconds: interval,
    reason: alive ? 'ok' : (ageSec <= -300 ? 'invalid' : 'stale'),
  };
}

/** Beim sauberen Beenden des Agenten: Heartbeat als "gestoppt" markieren (nur den eigenen). */
function markStopped(file = HEARTBEAT_FILE) {
  try {
    const hb = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (hb && hb.pid && hb.pid !== process.pid) return false; // fremden Heartbeat nie ueberschreiben
    fs.writeFileSync(file, JSON.stringify({ at: new Date().toISOString(), pid: process.pid, intervalSeconds: (hb && hb.intervalSeconds) || 60, stopped: true }));
    return true;
  } catch {
    return false;
  }
}

module.exports = { beat, read, markStopped, HEARTBEAT_FILE };
