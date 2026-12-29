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

const DATA_DIR = process.env.SERVNIX_DATA_DIR || path.join(__dirname, '..', 'data');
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
function read() {
  try {
    const hb = JSON.parse(fs.readFileSync(HEARTBEAT_FILE, 'utf8'));
    const at = new Date(hb.at).getTime();
    const ageSec = (Date.now() - at) / 1000;
    const interval = Number(hb.intervalSeconds) || 60;
    return {
      alive: ageSec <= interval * 2.5,
      at: hb.at,
      pid: hb.pid || null,
      ageSec: Math.round(ageSec),
      intervalSeconds: interval,
    };
  } catch {
    return { alive: false, at: null, pid: null, ageSec: null, intervalSeconds: null };
  }
}

module.exports = { beat, read, HEARTBEAT_FILE };
