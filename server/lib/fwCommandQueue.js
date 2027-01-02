'use strict';

/**
 * fwCommandQueue.js – gehaertete Delegations-Warteschlange fuer Firewall-Kommandos.
 *
 * Das gehaertete (nicht-root) Dashboard legt Kommandos ab; der als root laufende
 * Agent fuehrt NUR die fest zugelassenen Script-Kommandos aus. Sicherheits-
 * eigenschaften (Privilege Boundary):
 *
 *  - Feste Whitelist, strikte Argumentpruefung (nur Portnummern 1–65535).
 *  - Der Agent VERTRAUT der Dashboard-Validierung NIE: jedes Kommando wird beim
 *    Ausfuehren erneut validiert (validate()).
 *  - `lockdown` ist bewusst NICHT in der Whitelist (nie delegierbar).
 *  - Keine Shell: der Aufrufer nutzt execFile mit Array-Argumenten.
 *  - Request-ID (UUID) + Einmal-Nonce, Ablaufzeit, Status-Maschine
 *    (pending→running→success|failed|expired) und atomare Beanspruchung (claim)
 *    verhindern doppelte Ausfuehrung und Replays.
 *  - Datei-Lock serialisiert Schreiber; Schreiben atomar (tmp + rename).
 *  - Symlink-Schutz (lstat), Dateimodus 0660 (kein World-Zugriff), max. Queue-Groesse.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');
const fwConfig = require('./fw/config');

const DATA_DIR = require('./dataDir').resolveDataDir();
const QUEUE_FILE = path.join(DATA_DIR, 'fw-commands.json');
const LOCK_FILE = QUEUE_FILE + '.lock';
const MAX_KEEP = 50;
const MAX_PENDING = 20;                 // Queue-Ueberlaufschutz
const DEFAULT_TTL_MS = 60 * 1000;       // Auftrag laeuft nach 60s ab
const STATUSES = Object.freeze(['pending', 'running', 'success', 'failed', 'expired']);

const ALLOWED = new Set(['install', 'enable', 'disable', 'status', 'list-ports', 'list-udp-ports', 'allow-port', 'block-port', 'allow-udp-port', 'block-udp-port',
  'allow-internal', 'block-internal', 'honeypot-enable', 'honeypot-disable', 'block-ip', 'unblock-ip', 'fw-state', 'preflight', 'apply-proposal', 'confirm', 'rollback']);
const PORT_COMMANDS = new Set(['allow-port', 'block-port', 'allow-udp-port', 'block-udp-port']);
const INTERNAL_COMMANDS = new Set(['allow-internal', 'block-internal']);
const HONEYPOT_COMMANDS = new Set(['honeypot-enable', 'honeypot-disable']);
const IP_COMMANDS = new Set(['block-ip', 'unblock-ip']);
// Vorschlag uebernehmen / Aenderung bestaetigen: genau 16 Hex-Zeichen (Hash bzw. Token)
const HEX_COMMANDS = new Set(['apply-proposal', 'confirm']);
const ARG_COMMANDS = new Set([...PORT_COMMANDS, ...INTERNAL_COMMANDS, 'honeypot-enable', ...IP_COMMANDS, ...HEX_COMMANDS]);

// --- sichere Datei-Operationen (Symlink-Schutz + Lock) --------------------

function assertNotSymlink(file) {
  try {
    const st = fs.lstatSync(file);
    if (st.isSymbolicLink()) throw new Error('Sicherheitsabbruch: Queue-Datei ist ein Symlink');
  } catch (e) {
    if (e.code !== 'ENOENT') throw e; // nicht vorhanden ist ok
  }
}

function withLock(fn) {
  const deadline = Date.now() + 3000;
  let fd = null;
  for (;;) {
    try { fd = fs.openSync(LOCK_FILE, 'wx', 0o660); break; }
    catch (e) {
      if (e.code !== 'EEXIST') throw e;
      // verwaistes Lock aufraeumen (aelter als 10s)
      try { const st = fs.statSync(LOCK_FILE); if (Date.now() - st.mtimeMs > 10000) fs.unlinkSync(LOCK_FILE); } catch { /* egal */ }
      if (Date.now() > deadline) throw new Error('Queue-Lock konnte nicht erworben werden');
    }
  }
  try { return fn(); }
  finally { try { fs.closeSync(fd); } catch { /* egal */ } try { fs.unlinkSync(LOCK_FILE); } catch { /* egal */ } }
}

function loadRaw() {
  assertNotSymlink(QUEUE_FILE);
  try { const d = JSON.parse(fs.readFileSync(QUEUE_FILE, 'utf8')); return Array.isArray(d) ? d : []; }
  catch { return []; }
}

function saveRaw(list) {
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch { /* egal */ }
  assertNotSymlink(QUEUE_FILE);
  const tmp = QUEUE_FILE + '.tmp';
  assertNotSymlink(tmp);
  // 0660: nur Dashboard-User und Agent (gemeinsame Gruppe des setgid-Verzeichnisses),
  // KEINE World-Rechte.
  fs.writeFileSync(tmp, JSON.stringify(list.slice(-MAX_KEEP), null, 2), { mode: 0o660 });
  fs.renameSync(tmp, QUEUE_FILE);
  try { fs.chmodSync(QUEUE_FILE, 0o660); } catch { /* egal */ }
}

// --- Validierung (fail-closed) -------------------------------------------

/** Validiert Aktion + Argument. Gibt {ok, action, args} oder {ok:false, error}. */
function validate(action, arg) {
  if (typeof action !== 'string' || !ALLOWED.has(action)) return { ok: false, error: `Unerlaubtes Firewall-Kommando: ${action}` };
  if (PORT_COMMANDS.has(action)) {
    const n = Number(arg);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ok: false, error: 'Ungueltige Portnummer (1-65535)' };
    return { ok: true, action, args: [String(n)] };
  }
  if (INTERNAL_COMMANDS.has(action)) {
    if (!Array.isArray(arg) || arg.length < 3 || arg.length > 18) {
      return { ok: false, error: 'Interne Regel erwartet: tcp|udp Port mindestens_ein_Netz [weitere_Netze]' };
    }
    const [p, rawPort, ...rawNetworks] = arg.map((x) => String(x));
    if (p !== 'tcp' && p !== 'udp') return { ok: false, error: 'Protokoll muss tcp oder udp sein' };
    const n = Number(rawPort);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ok: false, error: 'Ungueltige Portnummer (1-65535)' };
    let networks;
    try { networks = rawNetworks.map((x) => fwConfig.parseInternalCidr(x, 'internal.from').cidr); }
    catch (e) { return { ok: false, error: e.message }; }
    return { ok: true, action, args: [p, String(n), ...[...new Set(networks)]] };
  }
  if (action === 'honeypot-enable') {
    const n = Number(arg);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ok: false, error: 'Ungueltiger Honeypot-Port (1-65535)' };
    return { ok: true, action, args: [String(n)] };
  }
  if (IP_COMMANDS.has(action)) {
    const ip = String(arg == null ? '' : arg).replace(/^::ffff:/i, '');
    if (net.isIP(ip) === 0) return { ok: false, error: 'Ungueltige IP-Adresse' };
    return { ok: true, action, args: [ip] };
  }
  if (HEX_COMMANDS.has(action)) {
    const h = String(arg == null ? '' : arg);
    if (!/^[0-9a-f]{16}$/.test(h)) return { ok: false, error: 'Ungueltiger Hash/Token (16 Hex-Zeichen)' };
    return { ok: true, action, args: [h] };
  }
  // Nicht-Port-Kommandos duerfen KEIN Argument tragen.
  if (arg != null && String(arg) !== '') return { ok: false, error: `${action} erwartet kein Argument` };
  return { ok: true, action, args: [] };
}

function nowExpired(c, now) { return c.expiresAt && new Date(c.expiresAt).getTime() <= now; }

// --- Warteschlange --------------------------------------------------------

/** Legt ein geprueftes Kommando ab. Gibt {id, nonce} zurueck. */
function enqueue(action, arg, { source = 'dashboard', ttlMs = DEFAULT_TTL_MS } = {}) {
  const v = validate(action, arg);
  if (!v.ok) throw new Error(v.error);
  return withLock(() => {
    const list = loadRaw();
    const pendingCount = list.filter((c) => c.status === 'pending' || c.status === 'running').length;
    if (pendingCount >= MAX_PENDING) throw new Error('Firewall-Warteschlange voll – bitte spaeter erneut versuchen');
    const now = Date.now();
    const id = crypto.randomUUID();
    const nonce = crypto.randomBytes(16).toString('hex');
    list.push({
      id, nonce, action: v.action, args: v.args, status: 'pending', source,
      createdAt: new Date(now).toISOString(), expiresAt: new Date(now + ttlMs).toISOString(), result: null,
    });
    saveRaw(list);
    return { id, nonce };
  });
}

/** Offene (noch nicht beanspruchte, nicht abgelaufene) Kommandos – nur lesend. */
function pending({ now = Date.now() } = {}) {
  return loadRaw().filter((c) => c.status === 'pending' && !nowExpired(c, now));
}

/**
 * ATOMARE Beanspruchung durch den Agenten: setzt genau EIN pending-Kommando auf
 * running und validiert es ERNEUT. Gibt das Kommando oder null zurueck.
 * Verhindert doppelte Ausfuehrung (ein bereits beanspruchtes/erledigtes Kommando
 * wird nie erneut zurueckgegeben).
 */
function claim(id, { now = Date.now() } = {}) {
  return withLock(() => {
    const list = loadRaw();
    const c = list.find((x) => x.id === id);
    if (!c) return null;
    if (c.status !== 'pending') return null;           // schon beansprucht/erledigt
    if (nowExpired(c, now)) { c.status = 'expired'; saveRaw(list); return null; }
    // Re-Validierung: der Agent vertraut dem Dateiinhalt NICHT.
    const revalidateArg = INTERNAL_COMMANDS.has(c.action)
      ? c.args
      : ARG_COMMANDS.has(c.action) ? c.args[0] : undefined;
    const v = validate(c.action, revalidateArg);
    if (!v.ok) { c.status = 'failed'; c.result = { ok: false, error: 'Re-Validierung fehlgeschlagen: ' + v.error }; saveRaw(list); return null; }
    c.status = 'running';
    c.startedAt = new Date(now).toISOString();
    // normalisierte, re-validierte Werte verwenden (nicht die ggf. manipulierten)
    c.action = v.action; c.args = v.args;
    saveRaw(list);
    return { id: c.id, nonce: c.nonce, action: v.action, args: v.args };
  });
}

/** Schliesst ein beanspruchtes Kommando ab (nur aus running). Einmalig. */
function complete(id, result, status) {
  return withLock(() => {
    const list = loadRaw();
    const c = list.find((x) => x.id === id);
    if (!c) return false;
    if (c.status !== 'running' && c.status !== 'pending') return false; // nicht doppelt
    c.status = status || (result && result.ok ? 'success' : 'failed');
    c.finishedAt = new Date().toISOString();
    c.result = { ok: !!(result && result.ok), code: (result && result.code) ?? null, stdout: (result && result.stdout) || '', stderr: (result && result.stderr) || '', error: (result && result.error) || null };
    saveRaw(list);
    return true;
  });
}

/** Markiert abgelaufene Kommandos (pending/running) als expired. */
function expireStale({ now = Date.now() } = {}) {
  return withLock(() => {
    const list = loadRaw();
    let n = 0;
    for (const c of list) {
      if ((c.status === 'pending' || c.status === 'running') && nowExpired(c, now)) { c.status = 'expired'; n++; }
    }
    if (n) saveRaw(list);
    return n;
  });
}

function get(id) { return loadRaw().find((c) => c.id === id) || null; }

module.exports = {
  enqueue, pending, claim, complete, expireStale, get, validate,
  ALLOWED, PORT_COMMANDS, INTERNAL_COMMANDS, HONEYPOT_COMMANDS, IP_COMMANDS, HEX_COMMANDS, STATUSES, MAX_PENDING, DEFAULT_TTL_MS, QUEUE_FILE,
};
