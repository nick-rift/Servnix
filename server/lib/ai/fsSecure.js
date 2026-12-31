'use strict';

/**
 * ai/fsSecure.js – sichere Datei-Primitive fuer KI-Konfiguration, Agent-Secrets
 * und die Key-Uebergabe zwischen Dashboard (nicht-root) und Agent (root).
 *
 * Rechtemodell (siehe docs/SECURITY.md, Abschnitt "KI-Provider: Dateien und Rechte"):
 *   Datenordner        Eigentuemer Dashboard-Benutzer, Gruppe = dessen Gruppe,
 *                      2775 (setgid) – vom Installer so angelegt.
 *   Geteilte Dateien   0640, Gruppe = Gruppe des Datenordners. Nie Gruppen-
 *   (nicht sensibel)   schreibbar, nie fuer "andere" lesbar.
 *   Agent-Secrets      eigener Ordner 0700 + Dateien 0600, Eigentuemer = Agent.
 *                      Das Dashboard kann sie weder lesen noch auflisten.
 *
 * Lesen: immer mit O_NOFOLLOW (kein Symlink) und fstat auf den geoeffneten
 * Deskriptor (kein TOCTOU), nur regulaere Dateien, Groessenlimit, erlaubte
 * Eigentuemer, maximale Rechte. Schreiben: O_EXCL-Tempdatei im Zielordner,
 * fsync, chmod/chown, rename, fsync Ordner.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const MAX_BYTES = 256 * 1024;

class SecureFsError extends Error {
  constructor(code) { super(code); this.code = code; }
}

function dataDir(env = process.env) { return env.SERVNIX_DATA_DIR || path.join(__dirname, '..', '..', 'data'); }
function readOnly(env = process.env) { return String(env.SERVNIX_DB_READONLY || '') === '1'; }
function uid() { return typeof process.getuid === 'function' ? process.getuid() : null; }

function statDir(dir) { try { const st = fs.lstatSync(dir); return st.isDirectory() ? st : null; } catch { return null; } }

/** Eigentuemer, die eine geteilte Datei im Datenordner besitzen duerfen. */
function sharedOwners(env = process.env) {
  const owners = new Set([0]);
  const me = uid(); if (me !== null) owners.add(me);
  const d = statDir(dataDir(env)); if (d) owners.add(d.uid);
  return owners;
}

/**
 * Datei sicher lesen.
 * @param {string} file
 * @param {object} o
 * @param {Set<number>} o.owners   erlaubte Eigentuemer
 * @param {number} o.forbiddenMode Bitmaske, die nicht gesetzt sein darf (z. B. 0o037)
 * @param {number|null} [o.groupGid] wenn Gruppen-Leserecht gesetzt ist: erwartete Gruppe
 * @param {boolean} [o.singleLink] nlink muss 1 sein
 * @returns {{text:string|null, problem:string|null, stat:object|null}}
 */
function readChecked(file, { owners, forbiddenMode, groupGid = null, singleLink = false, maxBytes = MAX_BYTES } = {}) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | O_NOFOLLOW); } catch (e) {
    if (e.code === 'ENOENT') return { text: null, problem: null, stat: null };
    if (e.code === 'ELOOP') return { text: null, problem: 'symlink', stat: null };
    if (e.code === 'EACCES' || e.code === 'EPERM') return { text: null, problem: 'permission-denied', stat: null };
    return { text: null, problem: 'unreadable', stat: null };
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { text: null, problem: 'not-regular-file', stat: st };
    if (singleLink && st.nlink !== 1) return { text: null, problem: 'hardlinked', stat: st };
    if (st.mode & forbiddenMode) return { text: null, problem: 'insecure-permissions', stat: st };
    if (owners && !owners.has(st.uid)) return { text: null, problem: 'foreign-owner', stat: st };
    if (groupGid !== null && (st.mode & 0o040) && st.gid !== groupGid) return { text: null, problem: 'foreign-group', stat: st };
    if (st.size > maxBytes) return { text: null, problem: 'too-large', stat: st };
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) { const n = fs.readSync(fd, buf, off, st.size - off, off); if (n <= 0) break; off += n; }
    return { text: buf.subarray(0, off).toString('utf8'), problem: null, stat: st };
  } finally { fs.closeSync(fd); }
}

function readJsonChecked(file, opts) {
  const r = readChecked(file, opts);
  if (r.text === null) return { data: null, problem: r.problem };
  try {
    const data = JSON.parse(r.text);
    if (!data || typeof data !== 'object' || Array.isArray(data)) return { data: null, problem: 'invalid-json' };
    return { data, problem: null };
  } catch { return { data: null, problem: 'invalid-json' }; }
}

/** Ueberschreibt den Inhalt einer regulaeren Datei (Zufall, dann Nullen). Best effort. */
function wipe(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_WRONLY | O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0) return;
    fs.writeSync(fd, crypto.randomBytes(st.size), 0, st.size, 0);
    fs.fsyncSync(fd);
    fs.writeSync(fd, Buffer.alloc(st.size), 0, st.size, 0);
    fs.fsyncSync(fd);
  } catch { /* best effort */ } finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* egal */ } }
}

function fsyncDir(dir) {
  let fd;
  try { fd = fs.openSync(dir, 'r'); fs.fsyncSync(fd); } catch { /* nicht ueberall moeglich */ } finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* egal */ } }
}

/**
 * Atomar schreiben. mode z. B. 0o640 (geteilt) oder 0o600 (Secret).
 * gid: Gruppe setzen (nur wenn erlaubt; Fehler werden ignoriert, die Rechte
 * bleiben dann eng). wipeOld: alte Datei vorher ueberschreiben.
 */
function atomicWrite(file, content, { mode, gid = null, wipeOld = false, env = process.env } = {}) {
  if (readOnly(env)) throw new SecureFsError('read-only');
  if (mode & 0o027) throw new SecureFsError('mode-too-open'); // nie Gruppe-schreibbar, nie "andere"
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o600);
  try {
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
    if (gid !== null) { try { fs.fchownSync(fd, -1, gid); } catch { /* nicht Mitglied -> bleibt Prozessgruppe */ } }
    fs.fchmodSync(fd, mode);
  } catch (e) {
    try { fs.closeSync(fd); } catch { /* egal */ }
    try { fs.unlinkSync(tmp); } catch { /* egal */ }
    throw e;
  }
  fs.closeSync(fd);
  try {
    if (wipeOld) wipe(file);
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* egal */ }
    throw e;
  }
  fsyncDir(dir);
}

function removeWiped(file, { env = process.env } = {}) {
  if (readOnly(env)) throw new SecureFsError('read-only');
  let st;
  try { st = fs.lstatSync(file); } catch { return false; }
  if (st.isFile()) wipe(file);
  try { fs.unlinkSync(file); } catch { return false; }
  fsyncDir(path.dirname(file));
  return true;
}

/**
 * Prozessuebergreifende Sperre per O_EXCL-Lockdatei (mit Ablauf gegen
 * verwaiste Sperren). fn wird synchron ausgefuehrt.
 */
function withLock(lockFile, fn, { timeoutMs = 5000, staleMs = 15000 } = {}) {
  const start = Date.now();
  for (;;) {
    try {
      const fd = fs.openSync(lockFile, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW, 0o600);
      fs.writeSync(fd, String(process.pid)); fs.closeSync(fd);
      break;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      try { const st = fs.lstatSync(lockFile); if (Date.now() - st.mtimeMs > staleMs) { fs.unlinkSync(lockFile); continue; } } catch { continue; }
      if (Date.now() - start > timeoutMs) throw new SecureFsError('lock-timeout');
      const until = Date.now() + 15; while (Date.now() < until) { /* kurz warten */ }
    }
  }
  try { return fn(); } finally { try { fs.unlinkSync(lockFile); } catch { /* egal */ } }
}

module.exports = {
  SecureFsError, dataDir, readOnly, uid, statDir, sharedOwners,
  readChecked, readJsonChecked, atomicWrite, removeWiped, wipe, fsyncDir, withLock, O_NOFOLLOW,
};
