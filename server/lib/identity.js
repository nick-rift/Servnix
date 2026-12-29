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

const DATA_DIR = process.env.SERVNIX_DATA_DIR || path.join(__dirname, '..', 'data');
const USERS_FILE = path.join(DATA_DIR, 'identity.json');
const SESS_FILE = path.join(DATA_DIR, 'sessions.json');
const DEFAULT_TTL_MS = 12 * 60 * 60 * 1000; // 12h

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

/** Startet MFA-Enrollment: erzeugt (noch nicht aktiviertes) Secret + otpauth-URL. */
function beginMfaEnrollment(username) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u) throw new Error('Benutzer nicht gefunden');
  const secret = totp.generateSecret();
  u.mfaSecret = secret;
  u.mfaEnabled = false; // erst nach erfolgreicher Bestaetigung aktiv
  saveUsers(users);
  return { secret, otpauthUrl: totp.otpauthUrl(secret, { label: `Servnix:${u.username}`, issuer: 'Servnix' }) };
}

/** Aktiviert MFA nach Bestaetigung mit einem gueltigen Code. */
function confirmMfa(username, token) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaSecret) throw new Error('Kein MFA-Enrollment aktiv');
  if (!totp.verifyTotp(u.mfaSecret, token)) return false;
  u.mfaEnabled = true;
  saveUsers(users);
  return true;
}

/** Deaktiviert MFA (nur mit gueltigem Code – verhindert Fremdabschaltung). */
function disableMfa(username, token) {
  const users = loadUsers();
  const u = users[String(username).toLowerCase()];
  if (!u || !u.mfaEnabled) return false;
  if (!totp.verifyTotp(u.mfaSecret, token)) return false;
  u.mfaEnabled = false;
  u.mfaSecret = null;
  saveUsers(users);
  return true;
}

/** Prueft einen MFA-Code (fail-closed). */
function verifyMfa(username, token) {
  const u = getUser(username);
  if (!u || !u.mfaEnabled || !u.mfaSecret) return false;
  return totp.verifyTotp(u.mfaSecret, token);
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
    expiresAt: new Date(now + ttlMs).toISOString(),
    revoked: false,
  };
  sessions[id] = sess;
  saveSessions(sessions);
  return sess;
}

/** fail-closed: unbekannt/abgelaufen/widerrufen/deaktiviert -> {ok:false}. */
function verifySession(id, { now = Date.now() } = {}) {
  if (!id) return { ok: false };
  const sessions = loadSessions();
  const s = sessions[id];
  if (!s || s.revoked) return { ok: false };
  if (new Date(s.expiresAt).getTime() <= now) return { ok: false, reason: 'expired' };
  const u = getUser(s.username);
  if (!u || u.disabled) return { ok: false, reason: 'user' };
  // aktuelle Rolle gewinnt (Rolle koennte seit Login geaendert worden sein)
  return { ok: true, session: { ...s, role: u.role } };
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
function sweepSessions({ now = Date.now() } = {}) {
  const sessions = loadSessions();
  let removed = 0;
  for (const [id, s] of Object.entries(sessions)) {
    if (s.revoked || new Date(s.expiresAt).getTime() <= now) { delete sessions[id]; removed++; }
  }
  saveSessions(sessions);
  return removed;
}

module.exports = {
  listUsers, getUser, createUser, setRole, setPassword, setDisabled,
  verifyPassword, beginMfaEnrollment, confirmMfa, disableMfa, verifyMfa,
  createSession, verifySession, revokeSession, revokeAllForUser, sweepSessions,
  USERS_FILE, SESS_FILE,
};
