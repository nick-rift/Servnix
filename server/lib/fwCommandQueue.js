'use strict';

/**
 * fwCommandQueue.js – Delegations-Warteschlange fuer Firewall-Kommandos.
 *
 * Das Dashboard laeuft gehaertet (nicht-root, NoNewPrivileges) und kann kein
 * `sudo` ausfuehren. Statt die Haertung aufzuweichen, legt es ein Kommando in
 * diese Warteschlange; der als root laufende Agent fuehrt NUR die hier fest
 * zugelassenen Kommandos des Firewall-Scripts aus (ohne sudo) und schreibt das
 * Ergebnis zurueck.
 *
 * Sicherheit: feste Whitelist, strikte Argumentpruefung (nur Portnummern),
 * keine beliebigen Shell-Befehle, Datei mit 0600.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = process.env.SERVNIX_DATA_DIR || path.join(__dirname, '..', 'data');
const QUEUE_FILE = path.join(DATA_DIR, 'fw-commands.json');
const MAX_KEEP = 50;

// Fest zugelassene Kommandos des Firewall-Scripts.
const ALLOWED = new Set(['install', 'enable', 'disable', 'status', 'list-ports', 'allow-port', 'block-port', 'fw-state']);
// Diese Kommandos erwarten GENAU eine Portnummer als Argument.
const PORT_COMMANDS = new Set(['allow-port', 'block-port']);

function load() { try { return JSON.parse(fs.readFileSync(QUEUE_FILE, 'utf8')); } catch { return []; } }
function save(list) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch { /* egal */ }
  const tmp = QUEUE_FILE + '.tmp';
  // 0660: Dashboard (User) UND Agent (root) teilen sich diese Datei ueber die
  // gemeinsame Gruppe des setgid-Datenverzeichnisses – wie die geteilte SQLite.
  fs.writeFileSync(tmp, JSON.stringify(list.slice(-MAX_KEEP), null, 2), { mode: 0o660 });
  fs.renameSync(tmp, QUEUE_FILE);
  try { fs.chmodSync(QUEUE_FILE, 0o660); } catch { /* egal */ }
}

/** Validiert Aktion + Argument (fail-closed). Gibt {ok, action, args} oder {ok:false, error}. */
function validate(action, arg) {
  if (!ALLOWED.has(action)) return { ok: false, error: `Unerlaubtes Firewall-Kommando: ${action}` };
  if (PORT_COMMANDS.has(action)) {
    const n = Number(arg);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ok: false, error: 'Ungueltige Portnummer' };
    return { ok: true, action, args: [String(n)] };
  }
  return { ok: true, action, args: [] };
}

/** Legt ein geprueftes Kommando in die Warteschlange. Gibt die Kommando-ID zurueck. */
function enqueue(action, arg, { source = 'dashboard' } = {}) {
  const v = validate(action, arg);
  if (!v.ok) throw new Error(v.error);
  const list = load();
  const id = crypto.randomUUID();
  list.push({ id, action: v.action, args: v.args, status: 'pending', source, createdAt: new Date().toISOString(), result: null });
  save(list);
  return id;
}

/** Offene Kommandos (fuer den Agenten). */
function pending() { return load().filter((c) => c.status === 'pending'); }

/** Markiert ein Kommando als erledigt und speichert das Ergebnis. */
function complete(id, result) {
  const list = load();
  const c = list.find((x) => x.id === id);
  if (!c) return false;
  c.status = 'done';
  c.finishedAt = new Date().toISOString();
  c.result = { ok: !!result.ok, code: result.code ?? null, stdout: result.stdout || '', stderr: result.stderr || '', error: result.error || null };
  save(list);
  return true;
}

function get(id) { return load().find((c) => c.id === id) || null; }

module.exports = { enqueue, pending, complete, get, validate, ALLOWED, PORT_COMMANDS, QUEUE_FILE };
