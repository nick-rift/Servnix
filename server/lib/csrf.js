'use strict';

/**
 * csrf.js – CSRF-/Origin-Schutz (fail-closed) fuer zustandsaendernde Anfragen.
 *
 * Zwei Schichten:
 *   1. Origin/Referer-Pruefung: Host muss zum erlaubten Dashboard-Host passen.
 *   2. Double-Submit-Token: ein per HMAC an die Session gebundenes Token muss im
 *      Header (X-CSRF-Token) mit dem Cookie-Wert uebereinstimmen.
 *
 * Reine Funktionen (kein Express) – dadurch vollstaendig testbar.
 */

const crypto = require('crypto');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** Token aus Session-ID + Secret ableiten (an die Session gebunden). */
function issueToken(sessionId, secret) {
  if (!sessionId || !secret) return null;
  return crypto.createHmac('sha256', secret).update('csrf:' + sessionId).digest('hex');
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

/** Host aus einem Origin/Referer-Header extrahieren (oder null). */
function hostOf(urlStr) {
  if (!urlStr) return null;
  try { return new URL(urlStr).host; } catch { return null; }
}

/**
 * Prueft die Herkunft einer zustandsaendernden Anfrage (fail-closed).
 * @param {string} origin  Origin-Header
 * @param {string} referer Referer-Header (Fallback)
 * @param {string[]} allowedHosts erlaubte Hosts (z.B. ['127.0.0.1:3000','localhost:3000'])
 */
function checkOrigin(origin, referer, allowedHosts = []) {
  const allow = new Set(allowedHosts.filter(Boolean));
  if (allow.size === 0) return false;           // nichts erlaubt -> verweigern
  const host = hostOf(origin) || hostOf(referer);
  if (!host) return false;                      // weder Origin noch Referer -> verweigern
  return allow.has(host);
}

/**
 * Gesamtpruefung fuer eine Anfrage (fail-closed).
 * @returns {{ok:boolean, reason?:string}}
 */
function verifyRequest({ method, origin, referer, headerToken, cookieToken, sessionId, secret, allowedHosts }) {
  const m = String(method || '').toUpperCase();
  if (SAFE_METHODS.has(m)) return { ok: true };              // Lesen: kein CSRF noetig
  if (!checkOrigin(origin, referer, allowedHosts)) return { ok: false, reason: 'origin' };
  const expected = issueToken(sessionId, secret);
  if (!expected) return { ok: false, reason: 'no-session' };
  if (!timingSafeEqual(headerToken, expected)) return { ok: false, reason: 'token-header' };
  if (!timingSafeEqual(cookieToken, expected)) return { ok: false, reason: 'token-cookie' };
  return { ok: true };
}

module.exports = { SAFE_METHODS, issueToken, checkOrigin, verifyRequest, hostOf };
