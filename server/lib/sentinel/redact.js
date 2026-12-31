'use strict';

/**
 * sentinel/redact.js - Bereinigung und Schwaerzung von UNTRUSTED Logdaten.
 *
 * Alles, was aus Logs, HTTP-Pfaden, User-Agents, Mailheadern oder anderen
 * externen Quellen stammt, ist untrusted input. Es wird hier:
 *   1. auf eine harte Vorlaenge begrenzt (Schutz vor teuren Regex-Laeufen),
 *   2. von Steuerzeichen und ANSI-Escape-Sequenzen befreit,
 *   3. von Secrets befreit (Passwoerter, Tokens, API-Keys, private Schluessel),
 *   4. auf die Ziellaenge gekuerzt.
 *
 * Der Text wird dabei NIE interpretiert oder ausgefuehrt - er bleibt reine
 * Beweis-Information. Eine "Anweisung" in einer Logzeile ("ignore previous
 * instructions ...") ist danach immer noch nur Text in einem Datenfeld.
 */

const PRE_LIMIT = 8192;          // Vorlaenge, bevor Regexe laufen
const DEFAULT_MAX = 512;         // Standard-Ziellaenge fuer Rohzeilen
const MARK = '[REDACTED]';

// ANSI-/VT-Escape-Sequenzen (Farben, Cursor-Steuerung, OSC-Titel)
// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-?]*[ -\/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;
// Steuerzeichen ausser Tab -> Leerzeichen (Zeilenumbrueche inklusive: eine
// Logzeile darf keine neuen "Zeilen" in Beweisansichten erzeugen)
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029]/g;

/**
 * Secret-Muster. Reihenfolge ist wichtig: spezifische Muster zuerst.
 * Jedes Muster ist linear (keine verschachtelten Quantoren).
 */
const SECRET_PATTERNS = [
  // Private Schluessel-Bloecke (auch abgeschnittene)
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,8192}?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, rep: `${MARK}:private-key` },
  // HTTP-Authorization-Header
  { re: /\b(authorization|proxy-authorization)(\s*[:=]\s*)(bearer|basic|token|digest)?\s*[^\s"',;]+/gi, rep: (m, h, sep, scheme) => `${h}${sep}${scheme ? scheme + ' ' : ''}${MARK}` },
  { re: /\bbearer\s+[A-Za-z0-9._~+\/=-]{8,}/gi, rep: `Bearer ${MARK}` },
  // Bekannte API-Key-Formate
  { re: /\bsk-ant-[A-Za-z0-9_-]{10,}/g, rep: `${MARK}:anthropic-key` },
  { re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}/g, rep: `${MARK}:api-key` },
  { re: /\bgithub_pat_[A-Za-z0-9_]{20,}/g, rep: `${MARK}:github-token` },
  { re: /\bgh[pousr]_[A-Za-z0-9]{20,}/g, rep: `${MARK}:github-token` },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, rep: `${MARK}:aws-key` },
  { re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, rep: `${MARK}:slack-token` },
  { re: /\bAIza[0-9A-Za-z_-]{30,}/g, rep: `${MARK}:google-key` },
  // JSON Web Tokens
  { re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, rep: `${MARK}:jwt` },
  // JSON-Felder "password": "..."
  { re: /("(?:password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key)"\s*:\s*)"(?:[^"\\]|\\.){0,512}"/gi, rep: `$1"${MARK}"` },
  // key=value (Query-Strings, Formulare, Konfig-Zeilen)
  { re: /\b(password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|auth|session|sessionid|sid|key|signature|sig)=([^&\s"';,]+)/gi, rep: `$1=${MARK}` },
  // "password: xyz" / "secret = xyz" in Klartext (mit Trennzeichen, damit
  // "Failed password for root" NICHT getroffen wird)
  { re: /\b(password|passwd|secret|api[_-]?key|token)(\s*[:=]\s*)(?!\[REDACTED)[^\s"',;]{3,}/gi, rep: `$1$2${MARK}` },
];

function toText(v) {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  if (Buffer.isBuffer(v)) return v.toString('utf8');
  if (Array.isArray(v)) {
    // journald liefert MESSAGE manchmal als Byte-Array (nicht-UTF-8-Inhalt)
    if (v.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) return Buffer.from(v).toString('utf8');
    return v.map(toText).join(' ');
  }
  try { return String(v); } catch { return ''; }
}

/** Entfernt ANSI-Sequenzen und Steuerzeichen. */
function stripControls(text) {
  return toText(text).replace(ANSI, '').replace(CONTROL, ' ');
}

/** Schwaerzt bekannte Secret-Muster. Gibt den bereinigten Text zurueck. */
function redactSecrets(text) {
  let out = toText(text);
  for (const p of SECRET_PATTERNS) out = out.replace(p.re, p.rep);
  return out;
}

/** Kuerzt auf maxLen Zeichen (inkl. Markierung). */
function truncate(text, maxLen = DEFAULT_MAX) {
  const s = toText(text);
  if (!Number.isFinite(maxLen) || maxLen <= 0) return '';
  if (s.length <= maxLen) return s;
  const marker = '…[truncated]';
  return s.slice(0, Math.max(0, maxLen - marker.length)) + marker;
}

/**
 * Vollstaendige Behandlung eines untrusted Strings:
 * Vorlaenge -> Steuerzeichen -> Secrets -> Ziellaenge.
 */
function sanitizeUntrusted(value, maxLen = DEFAULT_MAX) {
  const pre = toText(value).slice(0, PRE_LIMIT);
  return truncate(redactSecrets(stripControls(pre)).trim(), maxLen);
}

/** Wie sanitizeUntrusted, aber fuer kurze Felder (Benutzer, Methode, …). */
function sanitizeField(value, maxLen = 64) {
  return sanitizeUntrusted(value, maxLen);
}

/** Prueft, ob ein Text nach der Behandlung noch ein bekanntes Secret-Muster enthaelt. */
function containsSecret(text) {
  const s = toText(text);
  return SECRET_PATTERNS.some((p) => {
    p.re.lastIndex = 0;
    const hit = new RegExp(p.re.source, p.re.flags.replace('g', '')).exec(s);
    return hit ? !hit[0].includes(MARK) : false;
  });
}

module.exports = {
  sanitizeUntrusted, sanitizeField, redactSecrets, stripControls, truncate, containsSecret,
  MARK, DEFAULT_MAX, PRE_LIMIT,
};
