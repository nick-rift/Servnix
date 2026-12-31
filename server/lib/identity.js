'use strict';

/**
 * identity.js – Benutzer, Rollen, MFA-Enrollment und Sessions.
 *
 * - Benutzer: { username, role (admin|readonly), passwordHash, mfaSecret,
 *   mfaEnabled, disabled, createdAt }
 * - Sessions: { id, username, role, createdAt, expiresAt, revoked }
 * - Persistenz: JSON-Dateien im Datenverzeichnis (0600). Nur das Dashboard
 *   schreibt hier; der Agent macht keine Logins.
 * - fail-closed: ungueltige/abgelaufene/widerrufene Sessions gelten als nicht
 *   authentifiziert; MFA/Passwort werden zeitsicher geprueft.
 *
 * Keine externe Abhaengigkeit (scrypt + HMAC aus Node-Crypto, TOTP lokal).
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const auth = require('./auth');
const totp = require('./totp');
const rbac = require('./rbac');

const DATA_DIR = require('./dataDir').resolveDataDir();
const USERS_FILE = path.join(DATA_DIR, 'identity.json');
const SESS_FILE = path.join(DATA_DIR, 'sessions.json');
const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000; // 12h absolute Hoechstdauer
const DEFAULT_IDLE_MINUTES = 30;
const TOUCH_INTERVAL_MS = 30 * 1000; // lastSeenAt hoechstens alle 30 s schreiben

/** Inaktivitaets-Timeout: SESSION_IDLE_TIMEOUT_MINUTES (5–720), sonst 30 Minuten. */
function idleTimeoutMs(env = process.env) {
  const n = Number(env.SESSION_IDLE_TIMEOUT_MINUTES);
  return (Number.isInteger(n) && n >= 5 && n <= 720 ? n : DEFAULT_IDLE_MINUTES) * 60 * 1000;
}
const MFA_MAX_FAILURES = 5;                  // danach temporaere Sperre
const MFA_LOCK_MS = 15 * 60 * 1000;          // 15 Minuten
const RECOVERY_CODE_COUNT = 10;

function ensureDir() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); } catch { /* egal */ } }
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson(file, data) {
  ensureDir();
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, 0o600); } catch { /* egal */ }
}

function loadUsers() { return readJson(USERS_FILE, {}); }
function saveUsers(u) { writeJson(USERS_FILE, u); }
function loadSessions() { return readJson(SESS_FILE, {}); }
function saveSessions(s) { writeJson(SESS_FILE, s); }

// --- Benutzerverwaltung ---------------------------------------------------

function listUsers() {
  const users = loadUsers();
  return Object.values(users).map((u) => ({
    username: u.username, role: u.role, mfaEnabled: !!u.mfaEnabled, disabled: !!u.disabled, createdAt: u.createdAt,
  }));
}

function getUser(username) {
  if (!username) return null;
  return loadUsers()[String(username).toLowerCase()] || null;
}

function createUser({ username, password, role = 'readonly' }) {
  if (!username || !/^[a-zA-Z0-9_.-]{2,40}$/.test(username)) throw new Error('Ungueltiger Benutzername');
  if (!password || String(password).length < 8) throw new Error('Passwort zu kurz (min. 8 Zeichen)');
  if (!rbac.isRole(role)) throw new Error('Ungueltige Rolle');
  const users = loadUsers();
  const key = username.toLowerCase();
  if (users[key]) throw new Error('Benutzer existiert bereits');
  users[key] = {
    username, role, passwordHash: auth.hashPassword(password),
    mfaSecret: null, mfaEnabled: false, disabled: false, createdAt: new Date().toISOString(),
  };
  saveUsers(users);
  return { username, role };
}

function setRole(username, role) {
  if (!rbac.isRole(role)) throw new Error('Ungueltige Rolle');
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u) throw new Error('Benutzer nicht gefunden');
  u.role = role;
  saveUsers(users);
  return true;
}

function setPassword(username, password) {
  if (!password || String(password).length < 8) throw new Error('Passwort zu kurz (min. 8 Zeichen)');
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u) throw new Error('Benutzer nicht gefunden');
  u.passwordHash = auth.hashPassword(password);
  saveUsers(users);
  return true;
}

function setDisabled(username, disabled) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u) throw new Error('Benutzer nicht gefunden');
  u.disabled = !!disabled;
  saveUsers(users);
  return true;
}

// --- Passwort- & MFA-Pruefung --------------------------------------------

/** Prueft Benutzername + Passwort. fail-closed. Gibt {ok, user, mfaRequired}. */
function verifyPassword(username, password) {
  const u = getUser(username);
  if (!u || u.disabled) return { ok: false };
  if (!auth.verifyPassword(String(password || ''), u.passwordHash)) return { ok: false };
  return { ok: true, user: { username: u.username, role: u.role }, mfaRequired: !!u.mfaEnabled };
}

/**
 * Startet MFA-Enrollment. ERFORDERT erneute Admin-Authentifizierung (Passwort),
 * damit MFA nicht ohne Identitaetsnachweis neu eingerichtet werden kann.
 * Gibt (noch nicht aktiviertes) Secret + otpauth-URL zurueck. Das Secret wird
 * NICHT geloggt und nicht in Benutzerlisten/API-Antworten ausgegeben.
 */
function beginMfaEnrollment(username, { password } = {}) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u) throw new Error('Benutzer nicht gefunden');
  if (!auth.verifyPassword(String(password || ''), u.passwordHash)) throw new Error('Passwort-Bestaetigung erforderlich');
  const secret = totp.generateSecret();
  u.mfaSecret = secret;
  u.mfaLastCounter = null; // neues Secret -> neuer Zaehler
  u.mfaEnabled = false; // erst nach erfolgreicher Bestaetigung aktiv
  u.mfaFailCount = 0; u.mfaLockUntil = null;
  saveUsers(users);
  return { secret, otpauthUrl: totp.otpauthUrl(secret, { label: `Servnix:${u.username}`, issuer: 'Servnix' }) };
}

/**
 * Aktiviert MFA nach Bestaetigung mit einem gueltigen Code und erzeugt einmalige
 * Wiederherstellungscodes. Die Klartext-Codes werden EINMALIG zurueckgegeben
 * (nur gehasht gespeichert) – der Aufrufer muss sie dem Nutzer anzeigen.
 */
function confirmMfa(username, token) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaSecret) throw new Error('Kein MFA-Enrollment aktiv');
  const counter = totp.matchTotp(u.mfaSecret, token);
  if (counter === null) return { ok: false };
  u.mfaEnabled = true;
  u.mfaLastCounter = counter; // der Bestaetigungscode ist damit verbraucht
  u.mfaFailCount = 0; u.mfaLockUntil = null;
  const codes = genRecoveryCodes();
  u.recoveryCodes = codes.map((c) => auth.hashPassword(c));
  saveUsers(users);
  return { ok: true, recoveryCodes: codes };
}

/**
 * Deaktiviert MFA. ERFORDERT Passwort-Bestaetigung UND einen gueltigen MFA- oder
 * Wiederherstellungscode (verhindert Fremdabschaltung).
 */
function disableMfa(username, { password, token } = {}) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaEnabled) return false;
  if (!auth.verifyPassword(String(password || ''), u.passwordHash)) return false;
  const codeOk = acceptTotp(u, token) || consumeRecovery(u, token);
  if (!codeOk) { saveUsers(users); return false; }
  u.mfaEnabled = false;
  u.mfaSecret = null;
  u.mfaLastCounter = null;
  u.recoveryCodes = [];
  u.mfaFailCount = 0; u.mfaLockUntil = null;
  saveUsers(users);
  return true;
}

/** Ist MFA fuer diesen Nutzer gerade temporaer gesperrt? */
function mfaLocked(username, { now = Date.now() } = {}) {
  const u = getUser(username);
  return !!(u && u.mfaLockUntil && new Date(u.mfaLockUntil).getTime() > now);
}

/**
 * TOTP mit Replay-Schutz am User-Objekt (mutiert; Caller speichert): akzeptiert
 * nur einen Zeitschritt, der groesser ist als der zuletzt akzeptierte. Damit ist
 * ein Code nach erfolgreicher Verwendung verbraucht – in jeder Sitzung, auch
 * nach einem Neustart – und aeltere Codes aus dem Toleranzfenster ebenfalls.
 * -> 'ok' | 'replay' | 'invalid'
 */
function totpState(u, token, opts = {}) {
  const counter = totp.matchTotp(u.mfaSecret, token, opts);
  if (counter === null) return 'invalid';
  if (Number.isInteger(u.mfaLastCounter) && counter <= u.mfaLastCounter) return 'replay';
  u.mfaLastCounter = counter;
  return 'ok';
}
function acceptTotp(u, token, opts) { return totpState(u, token, opts) === 'ok'; }

/**
 * Prueft einen MFA-Code ODER Wiederherstellungscode (fail-closed) mit
 * Replay-Schutz und Rate-Limit: nach MFA_MAX_FAILURES Fehlversuchen (auch
 * wiederverwendete Codes zaehlen) temporaere Sperre.
 * -> { ok, reason: null|'invalid'|'replay'|'locked'|'not-enabled', method: 'totp'|'recovery'|null }
 */
function checkMfa(username, token, { now = Date.now(), time = null } = {}) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaEnabled || !u.mfaSecret) return { ok: false, reason: 'not-enabled', method: null };
  if (u.mfaLockUntil && new Date(u.mfaLockUntil).getTime() > now) return { ok: false, reason: 'locked', method: null };
  const st = totpState(u, token, time != null ? { time } : {});
  let method = st === 'ok' ? 'totp' : null;
  if (!method && st === 'invalid' && consumeRecovery(u, token)) method = 'recovery';
  if (method) {
    u.mfaFailCount = 0; u.mfaLockUntil = null;
    saveUsers(users);
    return { ok: true, reason: null, method };
  }
  u.mfaFailCount = (u.mfaFailCount || 0) + 1;
  if (u.mfaFailCount >= MFA_MAX_FAILURES) {
    u.mfaLockUntil = new Date(now + MFA_LOCK_MS).toISOString();
    u.mfaFailCount = 0;
  }
  saveUsers(users);
  return { ok: false, reason: st === 'replay' ? 'replay' : 'invalid', method: null };
}

/** Kompatibel: true/false. */
function verifyMfa(username, token, opts = {}) {
  return checkMfa(username, token, opts).ok;
}

/** Erzeugt neue Wiederherstellungscodes (Passwort-Bestaetigung noetig). Einmalige Rueckgabe. */
function regenerateRecoveryCodes(username, { password } = {}) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaEnabled) throw new Error('MFA ist nicht aktiv');
  if (!auth.verifyPassword(String(password || ''), u.passwordHash)) throw new Error('Passwort-Bestaetigung erforderlich');
  const codes = genRecoveryCodes();
  u.recoveryCodes = codes.map((c) => auth.hashPassword(c));
  saveUsers(users);
  return codes;
}

function recoveryCodesRemaining(username) {
  const u = getUser(username);
  return u && Array.isArray(u.recoveryCodes) ? u.recoveryCodes.length : 0;
}

function genRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
    // 10 Hex-Zeichen, gruppiert: z.B. "a1b2c-3d4e5"
    const raw = crypto.randomBytes(5).toString('hex');
    codes.push(raw.slice(0, 5) + '-' + raw.slice(5));
  }
  return codes;
}

/** Prueft/verbraucht einen Wiederherstellungscode am User-Objekt (mutiert; Caller speichert). */
function consumeRecovery(u, code) {
  if (!code || !Array.isArray(u.recoveryCodes) || !u.recoveryCodes.length) return false;
  const idx = u.recoveryCodes.findIndex((h) => auth.verifyPassword(String(code).trim(), h));
  if (idx === -1) return false;
  u.recoveryCodes.splice(idx, 1); // einmalig: verbraucht
  return true;
}

// --- Sessions -------------------------------------------------------------

function createSession(username, { ttlMs = DEFAULT_TTL_MS, now = Date.now() } = {}) {
  const u = getUser(username);
  if (!u || u.disabled) throw new Error('Benutzer nicht verfuegbar');
  const sessions = loadSessions();
  const id = crypto.randomBytes(32).toString('hex');
  const sess = {
    id, username: u.username, role: u.role,
    createdAt: new Date(now).toISOString(),
    lastSeenAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
    revoked: false,
  };
  sessions[id] = sess;
  saveSessions(sessions);
  return sess;
}

/**
 * fail-closed: unbekannt/abgelaufen/inaktiv/widerrufen/deaktiviert -> {ok:false}.
 * idleMs: Inaktivitaets-Timeout; touch=true (echte Nutzeraktion) verlaengert ihn –
 * nie ueber die absolute Hoechstdauer (expiresAt) hinaus.
 */
function verifySession(id, { now = Date.now(), idleMs = idleTimeoutMs(), touch = false } = {}) {
  if (!id) return { ok: false };
  const sessions = loadSessions();
  const s = sessions[id];
  if (!s || s.revoked) return { ok: false };
  const absolute = new Date(s.expiresAt).getTime();
  if (absolute <= now) return { ok: false, reason: 'expired' };
  let last = new Date(s.lastSeenAt || s.createdAt).getTime();
  if (!Number.isFinite(last)) return { ok: false, reason: 'invalid' };
  if (idleMs > 0 && now - last > idleMs) return { ok: false, reason: 'idle' };
  const u = getUser(s.username);
  if (!u || u.disabled) return { ok: false, reason: 'user' };
  if (touch && now - last >= TOUCH_INTERVAL_MS) {
    s.lastSeenAt = new Date(now).toISOString();
    last = now;
    saveSessions(sessions);
  }
  const idleExpiresAt = new Date(Math.min(last + idleMs, absolute)).toISOString();
  // aktuelle Rolle gewinnt (Rolle koennte seit Login geaendert worden sein)
  return { ok: true, session: { ...s, role: u.role }, idleExpiresAt };
}

function revokeSession(id) {
  const sessions = loadSessions();
  if (!sessions[id]) return false;
  sessions[id].revoked = true;
  saveSessions(sessions);
  return true;
}

function revokeAllForUser(username) {
  const sessions = loadSessions();
  let n = 0;
  for (const s of Object.values(sessions)) {
    if (s.username.toLowerCase() === String(username).toLowerCase() && !s.revoked) { s.revoked = true; n++; }
  }
  saveSessions(sessions);
  return n;
}

/** Abgelaufene/widerrufene Sessions aufraeumen. */
function sweepSessions({ now = Date.now(), idleMs = idleTimeoutMs() } = {}) {
  const sessions = loadSessions();
  let removed = 0;
  for (const [id, s] of Object.entries(sessions)) {
    const last = new Date(s.lastSeenAt || s.createdAt).getTime();
    if (s.revoked || new Date(s.expiresAt).getTime() <= now || (idleMs > 0 && now - last > idleMs)) { delete sessions[id]; removed++; }
  }
  saveSessions(sessions);
  return removed;
}

module.exports = {
  checkMfa,
  listUsers, getUser, createUser, setRole, setPassword, setDisabled,
  verifyPassword, beginMfaEnrollment, confirmMfa, disableMfa, verifyMfa, mfaLocked,
  regenerateRecoveryCodes, recoveryCodesRemaining,
  createSession, verifySession, revokeSession, revokeAllForUser, sweepSessions, idleTimeoutMs, DEFAULT_IDLE_MINUTES,
  USERS_FILE, SESS_FILE, MFA_MAX_FAILURES, MFA_LOCK_MS,
};
