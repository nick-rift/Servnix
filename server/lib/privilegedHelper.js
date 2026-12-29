'use strict';

/**
 * privilegedHelper.js - stark begrenzter Ausfuehrer fuer privilegierte Aktionen.
 *
 * Harte Regeln (per Design, nicht optional):
 *   - NUR fest definierte Aktionen aus ALLOWED (feste Whitelist).
 *   - NIEMALS eine Shell: ausschliesslich execFile(cmd, [args]) ohne shell.
 *   - KEINE ungeprueften Parameter: jede Aktion hat einen eigenen Validator,
 *     der Typ/Format/Grenzen prueft; was nicht passt, wird abgelehnt.
 *
 * Das Dashboard ruft diesen Helper (spaeter als root ueber sudo) mit genau
 * einem Aktionsnamen + validierten Parametern auf - nie mit freiem Text.
 */

const { execFile } = require('child_process');
const fs = require('fs');
const path = require('path');

const PID_RE = /^[1-9][0-9]{0,6}$/; // 1..9999999, keine 0, keine Sonderzeichen
const CONTAINER_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const IPV6_RE = /^[0-9a-fA-F:]{2,45}$/;

// Quarantaene-Verzeichnis bei JEDEM Aufruf aus der Umgebung lesen (nicht beim
// Modul-Laden festnageln) - sonst greift eine spaetere Konfiguration nicht und
// der Default /var/lib/... scheitert fuer nicht-root-Prozesse.
function quarantineDir() {
  return process.env.SERVNIX_QUARANTINE_DIR || '/var/lib/servnix/quarantine';
}

/** Jede erlaubte Aktion: validate(params) -> {ok,reason}; build(params) -> {cmd,args} ODER native(params). */
const ALLOWED = {
  stop_process: {
    validate(p) {
      if (!PID_RE.test(String(p.pid))) return { ok: false, reason: 'ungueltige PID' };
      if (Number(p.pid) <= 1) return { ok: false, reason: 'PID 0/1 ist nicht erlaubt' };
      return { ok: true };
    },
    build(p) { return { cmd: 'kill', args: ['-TERM', String(p.pid)] }; },
  },
  isolate_container: {
    validate(p) {
      if (!['docker', 'podman'].includes(p.engine)) return { ok: false, reason: 'engine muss docker|podman sein' };
      if (!CONTAINER_RE.test(String(p.container))) return { ok: false, reason: 'ungueltiger Containername' };
      if (!CONTAINER_RE.test(String(p.network || 'bridge'))) return { ok: false, reason: 'ungueltiges Netzwerk' };
      return { ok: true };
    },
    build(p) { return { cmd: p.engine, args: ['network', 'disconnect', String(p.network || 'bridge'), String(p.container)] }; },
  },
  disable_ssh_key: {
    validate(p) {
      if (!USER_RE.test(String(p.user))) return { ok: false, reason: 'ungueltiger Benutzer' };
      if (!/^[0-9a-f]{8,64}$/.test(String(p.fp))) return { ok: false, reason: 'ungueltiger Fingerprint' };
      return { ok: true };
    },
    // native: kommentiert den Key in authorized_keys aus (reversibel), kein Shell.
    native: true,
  },
  quarantine_file: {
    validate(p) {
      const f = String(p.path || '');
      if (!path.isAbsolute(f)) return { ok: false, reason: 'Pfad muss absolut sein' };
      if (f.includes('..') || f.includes('\0')) return { ok: false, reason: 'ungueltiger Pfad' };
      return { ok: true };
    },
    native: true,
  },
  block_egress: {
    validate(p) {
      const ip = String(p.ip || '');
      if (!IPV4_RE.test(ip) && !IPV6_RE.test(ip)) return { ok: false, reason: 'ungueltige IP (v4/v6)' };
      if (p.port != null && !(Number.isInteger(Number(p.port)) && p.port >= 1 && p.port <= 65535)) return { ok: false, reason: 'ungueltiger Port' };
      return { ok: true };
    },
    build(p) {
      const fam = IPV4_RE.test(String(p.ip)) ? 'ip' : 'ip6';
      const match = p.port ? ['daddr', String(p.ip), 'tcp', 'dport', String(p.port)] : ['daddr', String(p.ip)];
      return { cmd: 'nft', args: ['add', 'rule', fam, 'servnix_fw', 'output', ...match, 'drop'] };
    },
  },
};

function isAllowed(action) {
  return Object.prototype.hasOwnProperty.call(ALLOWED, action);
}

/** Validiert OHNE auszufuehren (fuer Dry-Run/Tests). */
function validate(action, params = {}) {
  if (!isAllowed(action)) return { ok: false, reason: `nicht erlaubte Aktion: ${action}` };
  return ALLOWED[action].validate(params);
}

function execFileP(cmd, args) {
  return new Promise((resolve) => {
    // Bewusst OHNE shell: Argumente werden nie interpretiert.
    execFile(cmd, args, { timeout: 15000 }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout || ''), stderr: String(stderr || (err && err.message) || '') });
    });
  });
}

function quarantineFile(p) {
  const dir = quarantineDir();
  fs.mkdirSync(dir, { recursive: true });
  const dest = path.join(dir, `${Date.now()}_${path.basename(p.path)}`);
  fs.renameSync(p.path, dest);
  return { ok: true, backup: { from: p.path, to: dest }, detail: `nach ${dest} verschoben` };
}

function restoreFile(backup) {
  if (!backup || !backup.to || !backup.from) return { ok: false, reason: 'kein Backup' };
  fs.renameSync(backup.to, backup.from);
  return { ok: true, detail: `zurueck nach ${backup.from}` };
}

/** Fuehrt eine erlaubte Aktion aus (nach Validierung). */
async function dispatch(action, params = {}) {
  const v = validate(action, params);
  if (!v.ok) return v;
  const def = ALLOWED[action];
  if (action === 'quarantine_file') return quarantineFile(params);
  if (def.native) return { ok: false, reason: `${action}: native Ausfuehrung noch nicht freigeschaltet` };
  const { cmd, args } = def.build(params);
  return execFileP(cmd, args);
}

module.exports = { ALLOWED, isAllowed, validate, dispatch, quarantineFile, restoreFile, quarantineDir };
