'use strict';

/**
 * authFailures.js - Protokoll fehlgeschlagener Dashboard-Logins mit
 * normalisierter Quell-IP und BEGRENZTER Aufbewahrung.
 *
 * Gespeichert wird ausschliesslich eine feste Liste von Feldern:
 *   at, ip, ipVersion, via, proxyIp, user, userKnown, reason, mode
 * - ip/proxyIp: normalisiert (clientIp.js), ungueltig -> null
 * - user: NUR ein existierender Benutzername; unbekannte Eingaben werden nie
 *   gespeichert (dort koennte sich z. B. ein versehentlich eingetipptes
 *   Passwort befinden)
 * - Passwoerter, MFA-/Wiederherstellungscodes, Tokens, Header oder der
 *   Request-Body werden NIE uebernommen - auch nicht, wenn ein Aufrufer sie
 *   versehentlich mitgibt (Whitelist statt Blacklist).
 *
 * Aufbewahrung (Datenschutz, IP-Adressen sind personenbezogen):
 *   AUTH_FAILURE_RETENTION_DAYS  Standard 30, erlaubt 1-365
 *   AUTH_FAILURE_MAX_ROWS        Standard 10000, erlaubt 100-100000
 * Aeltere bzw. ueberzaehlige Eintraege werden bei jedem neuen Eintrag und
 * periodisch durch den Agenten geloescht.
 *
 * Diese Daten liegen bewusst NICHT in der manipulationssicheren Event-Kette:
 * deren Eintraege sind nicht loeschbar, eine Aufbewahrungsfrist waere dort
 * nicht umsetzbar.
 */

const { normalizeIp, ipVersion } = require('./clientIp');

const REASONS = new Set(['password', 'mfa', 'mfa-locked', 'mfa-replay']);
const MODES = new Set(['session', 'basic']);
const VIAS = new Set(['socket', 'x-forwarded-for']);
const USERNAME = /^[a-zA-Z0-9_.-]{2,40}$/;

function clampInt(value, def, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

function retentionDays(env = process.env) {
  return clampInt(env.AUTH_FAILURE_RETENTION_DAYS, 30, 1, 365);
}

function maxRows(env = process.env) {
  return clampInt(env.AUTH_FAILURE_MAX_ROWS, 10000, 100, 100000);
}

/** Baut den zu speichernden Datensatz aus einer festen Feldliste (Whitelist). */
function sanitize(input = {}, now = Date.now()) {
  const ip = normalizeIp(input.ip);
  const proxyIp = normalizeIp(input.proxy ?? input.proxyIp);
  const known = input.userKnown === true && typeof input.user === 'string' && USERNAME.test(input.user);
  return {
    at: new Date(now).toISOString(),
    ip,
    ipVersion: ip ? ipVersion(ip) : null,
    via: VIAS.has(input.via) ? input.via : 'socket',
    proxyIp: input.via === 'x-forwarded-for' ? proxyIp : null,
    user: known ? input.user.toLowerCase() : null,
    userKnown: known,
    reason: REASONS.has(input.reason) ? input.reason : 'password',
    mode: MODES.has(input.mode) ? input.mode : 'session',
  };
}

function getDb(db) { return (db || require('./db')).get(); }

/** Loescht Eintraege ausserhalb der Aufbewahrungsfrist und ueber der Hoechstzahl. */
function prune({ db, env = process.env, now = Date.now() } = {}) {
  const before = new Date(now - retentionDays(env) * 86400000).toISOString();
  return getDb(db).pruneAuthFailures({ before, keep: maxRows(env) });
}

/** Speichert einen Fehlversuch (Whitelist) und setzt die Aufbewahrung durch. */
function record(input, { db, env = process.env, now = Date.now() } = {}) {
  const rec = sanitize(input, now);
  getDb(db).insertAuthFailure(rec);
  prune({ db, env, now });
  return rec;
}

/** Liest Fehlversuche (neueste zuerst). since = ms oder ISO. */
function list({ db, since = null, limit = 1000 } = {}) {
  const sinceIso = since == null ? null : (typeof since === 'number' ? new Date(since).toISOString() : String(since));
  return getDb(db).listAuthFailures({ since: sinceIso, limit });
}

module.exports = { record, prune, list, sanitize, retentionDays, maxRows, REASONS, MODES };
