'use strict';

/**
 * sentinel/eventModel.js - normalisiertes Sentinel-Event.
 *
 * Jede Logzeile / jeder Datensatz wird von den Parsern in genau dieses Format
 * gebracht. Das Modell ist bewusst streng:
 *   - unbekannte Quellen/Arten werden verworfen,
 *   - Zeilen OHNE lesbaren Zeitstempel ergeben KEIN Event (lieber nicht zaehlen
 *     als auf Basis alter/unklarer Daten erkennen),
 *   - IPs werden normalisiert und validiert,
 *   - alle Textfelder sind untrusted und werden bereinigt + geschwaerzt,
 *   - jedes Event traegt untrusted:true.
 *
 * Diese Events werden NICHT in die bestehende Event-Kette (events.js)
 * geschrieben - sie leben nur waehrend eines Sentinel-Laufs im Speicher.
 */

const net = require('net');
const { sanitizeUntrusted, sanitizeField } = require('./redact');

const SOURCES = Object.freeze(['sshd', 'auth', 'kernel-scan', 'nginx', 'mail', 'dashboard-auth']);

const KINDS = Object.freeze([
  'ssh-auth-failure',       // harter SSH-Fehlversuch (Failed password …)
  'ssh-invalid-user',       // Versuch mit nicht existierendem Benutzer
  'pam-auth-failure',       // PAM "authentication failure" (su, login, …)
  'sudo-auth-failure',      // sudo: falsches Passwort
  'scan-attempt',           // nftables-Log eines geblockten Verbindungsversuchs
  'http-request',           // eine Zeile aus dem Web-Access-Log
  'mail-auth-failure',      // Postfix SASL / Dovecot auth failed
  'dashboard-login-failure', // Audit-Event auth-login-failure
]);

const MAX_RAW = 512;

/** "::ffff:1.2.3.4" -> "1.2.3.4"; ungueltig -> null. Klammern/Ports entfernt. */
function normalizeIp(value) {
  if (value == null) return null;
  let s = String(value).trim();
  if (!s) return null;
  s = s.replace(/^\[|\]$/g, '');
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s);
  if (mapped) s = mapped[1];
  return net.isIP(s) ? s.toLowerCase() : null;
}

/** Private/LAN/Loopback/Link-Local? (fuer den Sicherheitsfilter) */
function isPrivateIp(ip) {
  const v = normalizeIp(ip);
  if (!v) return false;
  if (net.isIPv4(v)) {
    const [a, b] = v.split('.').map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127); // CGNAT
  }
  return v === '::1' || /^f[cd][0-9a-f]{2}:/i.test(v) || /^fe[89ab][0-9a-f]:/i.test(v);
}

function finiteInt(v, min, max) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) return null;
  return n;
}

/** Erlaubte Attribut-Felder je Art, alle bereinigt/validiert. */
function cleanAttrs(attrs = {}) {
  const out = {};
  if (attrs.port != null) { const p = finiteInt(attrs.port, 0, 65535); if (p != null) out.port = p; }
  if (attrs.dstPort != null) { const p = finiteInt(attrs.dstPort, 0, 65535); if (p != null) out.dstPort = p; }
  if (attrs.status != null) { const s = finiteInt(attrs.status, 100, 599); if (s != null) out.status = s; }
  if (attrs.method != null) {
    const m = sanitizeField(attrs.method, 16).toUpperCase();
    out.method = /^[A-Z_-]{1,16}$/.test(m) ? m : 'INVALID';
  }
  if (attrs.path != null) out.path = sanitizeUntrusted(attrs.path, 256);
  if (attrs.userAgent != null) out.userAgent = sanitizeUntrusted(attrs.userAgent, 256);
  if (attrs.proto != null) out.proto = sanitizeField(attrs.proto, 8).toLowerCase();
  if (attrs.tool != null) out.tool = sanitizeField(attrs.tool, 32);
  if (Array.isArray(attrs.tags)) out.tags = attrs.tags.slice(0, 8).map((t) => sanitizeField(t, 48)).filter(Boolean);
  return out;
}

/**
 * Baut ein Sentinel-Event. Gibt null zurueck, wenn es nicht gezaehlt werden darf
 * (unbekannte Quelle/Art, kein gueltiger Zeitstempel).
 */
function makeEvent({ source, kind, at, sourceIp = null, user = null, service = null, attrs = {}, raw = '' } = {}) {
  if (!SOURCES.includes(source) || !KINDS.includes(kind)) return null;
  const ts = Number(at);
  if (!Number.isFinite(ts) || ts <= 0) return null;
  return {
    source,
    kind,
    at: ts,
    sourceIp: normalizeIp(sourceIp),
    user: user == null || user === '' ? null : sanitizeField(user, 64),
    service: service == null ? null : sanitizeField(service, 32).toLowerCase(),
    attrs: cleanAttrs(attrs),
    raw: sanitizeUntrusted(raw, MAX_RAW),
    untrusted: true,
  };
}

module.exports = { makeEvent, normalizeIp, isPrivateIp, SOURCES, KINDS, MAX_RAW };
