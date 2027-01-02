'use strict';

/**
 * sessionAuth.js – opt-in Session-Authentifizierung fuer das Dashboard.
 *
 * Aktiv nur bei AUTH_MODE=session. Bietet:
 *   - Login (Passwort + optional MFA) -> HttpOnly-Session-Cookie
 *   - Logout (Session-Widerruf)
 *   - Session-Pruefung (fail-closed: ungueltig -> 401 / Login-Seite)
 *   - Rollen-Gate (readonly darf nicht schreiben -> 403, fail-closed)
 *   - CSRF-/Origin-Schutz fuer zustandsaendernde Anfragen
 *   - Audit-Events fuer Login/Logout
 *
 * Standard bleibt HTTP-Basic-Auth; diese Datei aendert daran nichts, solange
 * AUTH_MODE != session.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const identity = require('./identity');
const rbac = require('./rbac');
const csrf = require('./csrf');

const DATA_DIR = require('./dataDir').resolveDataDir();
const SECRET_FILE = path.join(DATA_DIR, 'session-secret');
const SESSION_COOKIE = 'sv_session';
const CSRF_COOKIE = 'sv_csrf';

/** Persistiertes HMAC-Secret (fuer CSRF-Token), ueber Neustarts stabil. */
function loadSecret() {
  if (process.env.SERVNIX_SESSION_SECRET) return process.env.SERVNIX_SESSION_SECRET;
  try { return fs.readFileSync(SECRET_FILE, 'utf8').trim(); } catch { /* neu erzeugen */ }
  const s = crypto.randomBytes(32).toString('hex');
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(SECRET_FILE, s, { mode: 0o600 }); } catch { /* egal */ }
  return s;
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function allowedHosts(req) {
  const host = req.headers.host;
  const list = [];
  if (host) list.push(host);
  // explizit konfigurierbare zusaetzliche Hosts (Reverse-Proxy)
  if (process.env.DASHBOARD_ALLOWED_HOSTS) {
    for (const h of process.env.DASHBOARD_ALLOWED_HOSTS.split(',')) if (h.trim()) list.push(h.trim());
  }
  return list;
}

/**
 * Entscheidet, ob Session-Cookies das Secure-Flag bekommen.
 *  - SESSION_COOKIE_SECURE=true  -> immer Secure (hinter HTTPS/Reverse-Proxy)
 *  - SESSION_COOKIE_SECURE=false -> nie (z.B. reiner localhost-SSH-Tunnel ueber http)
 *  - sonst 'auto': Secure nur, wenn die Anfrage ueber HTTPS kam.
 * Wichtig: Beim empfohlenen SSH-Tunnel (http://localhost) darf Secure NICHT
 * gesetzt sein, sonst sendet der Browser das Cookie nicht.
 */
function cookieSecure(req) {
  const cfg = String(process.env.SESSION_COOKIE_SECURE || 'auto').toLowerCase();
  if (cfg === 'true') return true;
  if (cfg === 'false') return false;
  return !!(req.secure || req.headers['x-forwarded-proto'] === 'https');
}

function setCookie(res, name, value, { httpOnly = true, maxAgeMs, secure, sameSite = 'Strict' } = {}) {
  // OAuth returns to the dashboard with a top-level GET from the provider.
  // The session cookie therefore needs Lax for that one browser navigation;
  // the CSRF cookie remains Strict below.
  const site = ['Strict', 'Lax', 'None'].includes(sameSite) ? sameSite : 'Strict';
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', `SameSite=${site}`];
  if (httpOnly) parts.push('HttpOnly');
  if (secure) parts.push('Secure');
  if (maxAgeMs != null) parts.push(`Max-Age=${Math.floor(maxAgeMs / 1000)}`);
  const prev = res.getHeader('Set-Cookie');
  const cookie = parts.join('; ');
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}
function clearCookie(res, name, { sameSite = 'Strict' } = {}) {
  const prev = res.getHeader('Set-Cookie');
  const site = ['Strict', 'Lax', 'None'].includes(sameSite) ? sameSite : 'Strict';
  const cookie = `${name}=; Path=/; Max-Age=0; SameSite=${site}`;
  res.setHeader('Set-Cookie', prev ? [].concat(prev, cookie) : cookie);
}

function create({ onFailure, onSuccess, audit, onAuthFailure } = {}) {
  const secret = loadSecret();
  const audited = typeof audit === 'function' ? audit : () => {};
  const loginPage = path.join(__dirname, '..', '..', 'public', 'login.html');

  // Pfade, die ohne Session erreichbar sein muessen:
  const PUBLIC_PATHS = new Set(['/login', '/login.html', '/login.css', '/login.js', '/api/auth/login', '/api/auth/me', '/api/health']);
  const BRAND_ASSET = /^\/brand\/[a-z0-9-]+\.(svg|png)$/;

  function getSession(req) {
    const cookies = parseCookies(req);
    const id = cookies[SESSION_COOKIE];
    // Nur echte Nutzeraktionen verlaengern den Inaktivitaets-Timeout: schreibende Anfragen
    // oder der Header X-Servnix-Activity (Eingabe in der letzten Minute). Hintergrund-Abfragen nicht.
    const touch = !csrf.SAFE_METHODS.has(req.method) || req.headers['x-servnix-activity'] === '1';
    const v = identity.verifySession(id, { touch });
    if (!v.ok) return null;
    req._svSessionId = id;
    req._svIdleExpiresAt = v.idleExpiresAt;
    return v.session;
  }

  // 1) Authentifizierung (fail-closed)
  function authGate(req, res, next) {
    if (PUBLIC_PATHS.has(req.path)) return next();
    // Logo/Favicon fuer die Login-Seite: nur GET, nur feste Bilddateien unter /brand/.
    if ((req.method === 'GET' || req.method === 'HEAD') && BRAND_ASSET.test(req.path)) return next();
    const session = getSession(req);
    if (session) {
      req.user = { username: session.username, role: session.role };
      // Re-issue an older session cookie (for example one created before the
      // ChatGPT OAuth fix) with the current attributes. This keeps a valid
      // existing login usable for the top-level OAuth callback without forcing
      // the user to clear cookies or log in twice.
      setCookie(res, SESSION_COOKIE, req._svSessionId, {
        httpOnly: true,
        secure: cookieSecure(req),
        sameSite: 'Lax',
        maxAgeMs: 12 * 3600 * 1000,
      });
      return next();
    }
    // Nicht authentifiziert:
    if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Nicht authentifiziert', login: '/login' });
    // HTML-Navigation -> Login-Seite
    try { return res.status(401).sendFile(loginPage); } catch { return res.status(401).send('Login erforderlich.'); }
  }

  // 2) CSRF/Origin fuer zustandsaendernde Anfragen (fail-closed)
  function csrfGate(req, res, next) {
    if (csrf.SAFE_METHODS.has(req.method)) return next();
    if (req.path === '/api/auth/login') return next(); // Login selbst hat noch keine Session
    const cookies = parseCookies(req);
    const r = csrf.verifyRequest({
      method: req.method,
      origin: req.headers.origin,
      referer: req.headers.referer,
      headerToken: req.headers['x-csrf-token'],
      cookieToken: cookies[CSRF_COOKIE],
      sessionId: req._svSessionId,
      secret,
      allowedHosts: allowedHosts(req),
    });
    if (!r.ok) return res.status(403).json({ error: 'CSRF-/Origin-Pruefung fehlgeschlagen', reason: r.reason });
    next();
  }

  // 3) Rollen-Gate (readonly darf nicht schreiben, fail-closed)
  function rbacGate(req, res, next) {
    if (csrf.SAFE_METHODS.has(req.method)) return next();
    if (req.path.startsWith('/api/auth/')) return next();
    const role = req.user && req.user.role;
    if (!rbac.can(role, req.method)) {
      return res.status(403).json({ error: 'Keine Berechtigung fuer diese Aktion (nur Admin).' });
    }
    next();
  }

  function mountRoutes(app) {
    app.get('/login', (req, res) => {
      try { res.sendFile(loginPage); } catch { res.status(500).send('Login-Seite fehlt.'); }
    });
    app.post('/api/auth/login', (req, res) => {
      const ip = req.socket.remoteAddress;
      const { username, password, mfa, recoveryCode } = req.body || {};
      // Protokolliert wird NUR ein existierender Benutzername. Eine unbekannte
      // Eingabe kann z. B. ein versehentlich eingetipptes Passwort sein und
      // landet daher nie im (nicht loeschbaren) Audit oder im Login-Protokoll.
      const uname = typeof username === 'string' && username.length <= 64 ? username : '';
      const known = uname ? identity.getUser(uname) : null;
      const knownName = known ? String(known.username || uname).toLowerCase() : null;
      const auditUser = knownName || '(unbekannt)';
      // Fehlversuch mit normalisierter Quell-IP melden (Passwort/Codes nie).
      const reportFailure = (reason) => {
        if (typeof onAuthFailure !== 'function') return;
        try { onAuthFailure(req, { user: knownName, userKnown: !!known, reason }); } catch { /* darf den Login nie stoeren */ }
      };
      const r = identity.verifyPassword(username, password);
      if (!r.ok) {
        if (onFailure) onFailure(ip);
        reportFailure('password');
        audited({ type: 'auth-login-failure', severity: 'medium', source: 'dashboard', evidence: [`user=${auditUser}`, 'reason=password'] });
        return res.status(401).json({ error: 'Anmeldung fehlgeschlagen' });
      }
      if (r.mfaRequired) {
        if (identity.mfaLocked(username)) {
          reportFailure('mfa-locked');
          audited({ type: 'auth-mfa-locked', severity: 'high', source: 'dashboard', evidence: [`user=${auditUser}`] });
          return res.status(429).json({ error: 'Zu viele MFA-Fehlversuche. Bitte spaeter erneut versuchen.', mfaRequired: true });
        }
        const code = recoveryCode || mfa;
        if (!code) return res.status(401).json({ error: 'MFA erforderlich', mfaRequired: true });
        // checkMfa akzeptiert TOTP (mit Replay-Schutz) ODER Wiederherstellungscode
        // (einmalig), mit Rate-Limit/Sperre.
        const m = identity.checkMfa(username, code);
        if (!m.ok) {
          const replay = m.reason === 'replay';
          if (onFailure) onFailure(ip);
          reportFailure(replay ? 'mfa-replay' : 'mfa');
          audited({ type: 'auth-mfa-failure', severity: replay ? 'high' : 'medium', source: 'dashboard', evidence: [`user=${auditUser}`, replay ? 'reason=mfa-replay' : 'reason=mfa'] });
          return res.status(401).json({ error: replay ? 'Dieser MFA-Code wurde bereits verwendet. Bitte den naechsten Code abwarten.' : 'MFA-/Wiederherstellungscode ungueltig', mfaRequired: true, ...(replay ? { reason: 'mfa-replay' } : {}) });
        }
      }
      // Session-Fixation-Schutz: immer eine FRISCHE Session erzeugen; ein evtl.
      // mitgeschicktes altes Session-Cookie wird widerrufen.
      const old = parseCookies(req)[SESSION_COOKIE];
      if (old) identity.revokeSession(old);
      const session = identity.createSession(r.user.username);
      const secure = cookieSecure(req);
      // SameSite=Lax is required for the official ChatGPT OAuth callback:
      // OpenAI returns the browser to /auth/callback with a top-level GET.
      // The callback is still bound to this session by PKCE + state. Keep the
      // CSRF token Strict because it is not needed during that callback.
      setCookie(res, SESSION_COOKIE, session.id, { httpOnly: true, secure, sameSite: 'Lax', maxAgeMs: 12 * 3600 * 1000 });
      setCookie(res, CSRF_COOKIE, csrf.issueToken(session.id, secret), { httpOnly: false, secure, sameSite: 'Strict', maxAgeMs: 12 * 3600 * 1000 });
      if (onSuccess) onSuccess(ip);
      audited({ type: 'auth-login-success', severity: 'info', source: 'dashboard', evidence: [`user=${r.user.username}`, `role=${r.user.role}`] });
      res.json({ ok: true, user: { username: r.user.username, role: r.user.role } });
    });

    app.post('/api/auth/logout', (req, res) => {
      const cookies = parseCookies(req);
      const id = cookies[SESSION_COOKIE];
      if (id) identity.revokeSession(id);
      clearCookie(res, SESSION_COOKIE, { sameSite: 'Lax' });
      clearCookie(res, CSRF_COOKIE, { sameSite: 'Strict' });
      audited({ type: 'auth-logout', severity: 'info', source: 'dashboard' });
      res.json({ ok: true });
    });

    app.get('/api/auth/me', (req, res) => {
      const session = getSession(req);
      if (!session) return res.status(401).json({ authenticated: false });
      res.json({ authenticated: true, user: { username: session.username, role: session.role },
        expiresAt: session.expiresAt, idleExpiresAt: req._svIdleExpiresAt || null, idleTimeoutMinutes: identity.idleTimeoutMs() / 60000 });
    });
  }

  return { authGate, csrfGate, rbacGate, mountRoutes, SESSION_COOKIE, CSRF_COOKIE };
}

module.exports = { create, parseCookies, SESSION_COOKIE, CSRF_COOKIE };
