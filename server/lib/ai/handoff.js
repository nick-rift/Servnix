'use strict';

/**
 * ai/handoff.js – write-only Uebergabe von Auftraegen (z. B. API-Key setzen)
 * vom Dashboard (nicht-root) an den Agenten (root).
 *
 * Uebergabe-Ordner <Datenordner>/ai-handoff:
 *   - Eigentuemer = Agent, Gruppe = Gruppe des Datenordners, Rechte 01730:
 *       Agent rwx · Gruppe -wx (anlegen, aber NICHT auflisten/lesen) ·
 *       andere nichts · Sticky-Bit (niemand loescht/umbenennt fremde Dateien).
 *   - Das Dashboard legt <id>.req mit O_EXCL|O_NOFOLLOW und 0600 an. Danach
 *     liest es die Datei nie wieder; es kennt nur die ID.
 *   - Der Agent prueft jede Datei (regulaer, kein Symlink/Hardlink, 0600,
 *     erlaubter Eigentuemer, Groesse, Alter), liest sie, UEBERSCHREIBT und
 *     loescht sie sofort (Einmal-Verbrauch) und fuehrt erst dann den Auftrag aus.
 *   - Ergebnis <id>.res (0640, Gruppe des Datenordners) enthaelt nur Status-
 *     codes – nie einen Key. Das Dashboard liest es ueber die bekannte ID.
 * Der Key selbst landet nur im Agent-Secret-Store (ai/secretStore.js).
 *
 * Bedrohungsmodell und Grenzen: docs/SECURITY.md.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const sfs = require('./fsSecure');

const DIR_NAME = 'ai-handoff';
const DIR_MODE = 0o1730;
const MAX_REQ_BYTES = 16 * 1024;
const MAX_AGE_MS = 5 * 60 * 1000;
const RESULT_TTL_MS = 10 * 60 * 1000;
const ID_RE = /^[a-f0-9]{32}$/;
const ACTIONS = new Set(['set-key', 'remove-key', 'set-oauth', 'remove-oauth', 'test', 'list-models', 'copilot-analyze']);
const INCIDENT_ID_RE = /^[A-Za-z0-9_-]{1,100}$/;
const USER_RE = /^[a-zA-Z0-9_.-]{1,40}$/;

class HandoffError extends Error {
  constructor(code) { super(code); this.code = code; }
}

function handoffDir(env = process.env) { return path.join(sfs.dataDir(env), DIR_NAME); }

/* ================================================================== Dashboard-Seite */

/** Ist der Uebergabe-Ordner sicher und vom Agenten angelegt? -> problem|null */
function checkDirForClient(env) {
  let st;
  try { st = fs.lstatSync(handoffDir(env)); } catch { return 'agent-not-ready'; }
  if (st.isSymbolicLink() || !st.isDirectory()) return 'insecure-handoff-dir';
  if ((st.mode & 0o007) !== 0 || (st.mode & 0o1000) === 0) return 'insecure-handoff-dir';
  if (!sfs.sharedOwners(env).has(st.uid)) return 'insecure-handoff-dir';
  return null;
}

/**
 * Auftrag einreichen. Gibt nur die ID zurueck.
 * @param {{action:string, provider?:string, key?:string, oauth?:object, requestedBy?:string}} req
 */
function submit(req, { env = process.env, now = Date.now() } = {}) {
  if (sfs.readOnly(env)) throw new HandoffError('read-only');
  if (!req || !ACTIONS.has(req.action)) throw new HandoffError('unsupported-action');
  const problem = checkDirForClient(env);
  if (problem) throw new HandoffError(problem);
  const id = crypto.randomBytes(16).toString('hex');
  const body = JSON.stringify({
    v: 1, id, action: req.action,
    provider: typeof req.provider === 'string' ? req.provider.slice(0, 40) : null,
    key: typeof req.key === 'string' ? req.key : undefined,
    oauth: req.oauth && typeof req.oauth === 'object' ? req.oauth : undefined,
    incidentId: typeof req.incidentId === 'string' && INCIDENT_ID_RE.test(req.incidentId) ? req.incidentId : undefined,
    requestedBy: typeof req.requestedBy === 'string' && USER_RE.test(req.requestedBy) ? req.requestedBy : null,
    at: new Date(now).toISOString(),
  });
  if (Buffer.byteLength(body) > MAX_REQ_BYTES) throw new HandoffError('request-too-large');
  const file = path.join(handoffDir(env), `${id}.req`);
  const tmp = path.join(handoffDir(env), `.${id}.tmp`);
  // In Tempdatei schreiben und erst vollstaendig umbenennen: der Agent sieht nie halbe Auftraege.
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | sfs.O_NOFOLLOW, 0o600);
  try { fs.writeSync(fd, body); fs.fsyncSync(fd); fs.fchmodSync(fd, 0o600); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
  return { id };
}

/** Ergebnis abfragen: { state:'pending'|'done'|'unknown', result? } */
function result(id, { env = process.env } = {}) {
  if (!ID_RE.test(String(id || ''))) return { state: 'unknown' };
  const dir = handoffDir(env);
  const d = sfs.statDir(sfs.dataDir(env));
  const r = sfs.readJsonChecked(path.join(dir, `${id}.res`), { owners: sfs.sharedOwners(env), forbiddenMode: 0o037, groupGid: d ? d.gid : null, maxBytes: 16 * 1024 });
  if (r.data) return { state: 'done', result: r.data };
  try { fs.lstatSync(path.join(dir, `${id}.req`)); return { state: 'pending' }; } catch { return { state: 'unknown' }; }
}

/** Kurz auf das Ergebnis warten (Polling, ohne Busy-Wait). */
async function awaitResult(id, { env = process.env, timeoutMs = 10000, intervalMs = 150 } = {}) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const r = result(id, { env });
    if (r.state === 'done' || Date.now() >= end) return r;
    await new Promise((res) => setTimeout(res, intervalMs));
  }
}

/* ================================================================== Agent-Seite */

/** Ordner anlegen/haerten (nur der Agent). -> problem|null */
function ensureDir(env = process.env) {
  if (sfs.readOnly(env)) return 'read-only';
  const dataSt = sfs.statDir(sfs.dataDir(env));
  if (!dataSt) return 'data-dir-missing';
  const dir = handoffDir(env);
  let st;
  try { st = fs.lstatSync(dir); } catch {
    fs.mkdirSync(dir, { mode: 0o700 });
    st = fs.lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return 'insecure-handoff-dir';
  const me = sfs.uid();
  if (me !== null && st.uid !== me) {
    // Alte Installationen konnten den Ordner durch ein rekursives chown im
    // Services-Skript dem Dashboard-Benutzer ueberlassen. Das ist der einzige
    // fremde Eigentuemer, den der Agent uebernehmen darf: Er ist zugleich der
    // Eigentuemer des Datenordners und damit der erwartete Dashboard-Account.
    // Alle anderen Eigentuemer bleiben fail-closed.
    if (st.uid !== dataSt.uid) return 'foreign-owner';
    try { fs.chownSync(dir, me, dataSt.gid); } catch { return 'foreign-owner'; }
    try { st = fs.lstatSync(dir); } catch { return 'foreign-owner'; }
    if (st.uid !== me) return 'foreign-owner';
  }
  try { fs.chownSync(dir, -1, dataSt.gid); } catch { /* ohne Recht: Gruppe bleibt */ }
  fs.chmodSync(dir, DIR_MODE);
  return null;
}

/** Erlaubte Einreicher: Agent selbst und Eigentuemer des Datenordners (Dashboard-Benutzer). */
function submitters(env) {
  const s = new Set();
  if (sfs.uid() !== null) s.add(sfs.uid());
  const d = sfs.statDir(sfs.dataDir(env)); if (d) s.add(d.uid);
  return s;
}

function writeResult(env, id, data) {
  const d = sfs.statDir(sfs.dataDir(env));
  sfs.atomicWrite(path.join(handoffDir(env), `${id}.res`), JSON.stringify({ id, at: new Date().toISOString(), ...data }), { mode: 0o640, gid: d ? d.gid : null, env });
}

/** Liest und verbraucht eine Auftragsdatei. -> { req } | { problem } */
function consume(env, file, now) {
  let fd;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | sfs.O_NOFOLLOW); } catch (e) {
    // Symlink & Co.: nur den Verzeichniseintrag entfernen, nie dem Link folgen.
    try { fs.unlinkSync(file); } catch { /* egal */ }
    return { problem: e.code === 'ELOOP' ? 'symlink' : 'unreadable' };
  }
  let text = null; let problem = null;
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) problem = 'not-regular-file';
    else if (st.nlink !== 1) problem = 'hardlinked';
    else if (st.mode & 0o077) problem = 'insecure-permissions';
    else if (!submitters(env).has(st.uid)) problem = 'foreign-owner';
    else if (st.size > MAX_REQ_BYTES) problem = 'too-large';
    else if (now - st.mtimeMs > MAX_AGE_MS) problem = 'expired';
    else {
      const buf = Buffer.alloc(st.size);
      fs.readSync(fd, buf, 0, st.size, 0);
      text = buf.toString('utf8');
      buf.fill(0);
    }
  } finally { fs.closeSync(fd); }
  // Einmal-Verbrauch: immer ueberschreiben und loeschen – auch bei Fehlern.
  sfs.wipe(file);
  try { fs.unlinkSync(file); } catch { /* egal */ }
  if (problem) return { problem };
  try {
    const req = JSON.parse(text);
    text = null;
    return { req };
  } catch { return { problem: 'invalid-json' }; }
}

/**
 * Einen Durchlauf verarbeiten. handlers[action](req) -> { ok, reason?, ...status }
 * (nie mit Key). audit(evt) protokolliert nur Provider-ID und Aktion.
 */
async function processOnce({ env = process.env, now = Date.now(), handlers = {}, audit = () => {}, log = () => {} } = {}) {
  const dir = handoffDir(env);
  let names;
  try { names = fs.readdirSync(dir); } catch { return { processed: 0 }; }
  let processed = 0;
  for (const name of names) {
    const full = path.join(dir, name);
    // Aufraeumen: alte Ergebnisse und verwaiste Tempdateien.
    if (name.endsWith('.res') || name.endsWith('.tmp')) {
      try { const st = fs.lstatSync(full); if (now - st.mtimeMs > (name.endsWith('.res') ? RESULT_TTL_MS : MAX_AGE_MS)) sfs.removeWiped(full, { env }); } catch { /* egal */ }
      continue;
    }
    const m = /^([a-f0-9]{32})\.req$/.exec(name);
    if (!m) { sfs.removeWiped(full, { env }); continue; }
    const id = m[1];
    const c = consume(env, full, now);
    processed++;
    if (c.problem) {
      log(`[ai-handoff] Auftrag verworfen: ${c.problem}`);
      audit({ type: 'ai-handoff-rejected', evidence: [`action=rejected`, `reason=${c.problem}`] });
      try { writeResult(env, id, { ok: false, reason: c.problem }); } catch { /* egal */ }
      continue;
    }
    const req = c.req;
    const valid = req && req.v === 1 && req.id === id && ACTIONS.has(req.action);
    const provider = req && typeof req.provider === 'string' ? req.provider.replace(/[^a-z-]/g, '').slice(0, 40) : null;
    if (!valid) {
      if (req) delete req.key;
      audit({ type: 'ai-handoff-rejected', evidence: ['action=rejected', 'reason=invalid-request'] });
      try { writeResult(env, id, { ok: false, reason: 'invalid-request' }); } catch { /* egal */ }
      continue;
    }
    let out;
    try {
      const h = handlers[req.action];
      const incidentId = typeof req.incidentId === 'string' && INCIDENT_ID_RE.test(req.incidentId) ? req.incidentId : null;
      out = h ? await h({ action: req.action, provider, key: req.key, oauth: req.oauth, incidentId, requestedBy: req.requestedBy || null }) : { ok: false, reason: 'unsupported-action' };
    } catch (e) {
      out = { ok: false, reason: String((e && e.code) || 'handler-error').replace(/[^a-z0-9:._-]/gi, '').slice(0, 60) };
    } finally {
      delete req.key;
      delete req.oauth;
    }
    audit({ type: `ai-${req.action}`, evidence: [`provider=${provider || 'none'}`, `action=${req.action}`] });
    try { writeResult(env, id, { action: req.action, provider, ...out }); } catch (e) { log(`[ai-handoff] Ergebnis nicht schreibbar: ${e.code || 'error'}`); }
  }
  return { processed };
}

/** Dauerbetrieb im Agenten. Fehler stoppen den Agenten nie. */
function start({ env = process.env, handlers, audit, log = console.log, intervalMs = 1000, timers = { setInterval, clearInterval } } = {}) {
  const problem = ensureDir(env);
  if (problem) { log(`[ai-handoff] nicht gestartet: ${problem}`); return { stop() {}, problem }; }
  let busy = false;
  const tick = async () => {
    if (busy) return;
    busy = true;
    try { await processOnce({ env, handlers, audit, log }); } catch (e) { log(`[ai-handoff] Fehler: ${(e && e.code) || 'error'}`); } finally { busy = false; }
  };
  const t = timers.setInterval(tick, intervalMs);
  if (t && t.unref) t.unref();
  tick();
  return { stop() { timers.clearInterval(t); }, problem: null };
}

module.exports = { DIR_NAME, DIR_MODE, ACTIONS, HandoffError, handoffDir, submit, result, awaitResult, ensureDir, processOnce, start, checkDirForClient };
