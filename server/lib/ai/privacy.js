'use strict';

/**
 * ai/privacy.js – Bereinigung ALLER Daten, bevor sie einen KI-Provider erreichen.
 *
 * Immer (jeder Modus):
 *   - Steuerzeichen/ANSI entfernen, Laengen begrenzen
 *   - Secrets schwaerzen (Muster aus sentinel/redact: private Schluessel,
 *     Authorization/Bearer, API-Keys bekannter Formate, JWT, password=/token=…)
 *   - exakte Treffer bekannter, konfigurierter API-Keys schwaerzen
 *   - Werte unter Schluesselnamen wie password, secret, token, key, cookie,
 *     authorization, session komplett schwaerzen
 * Zusaetzlich im strict-Modus (Standard) – PII pseudonymisieren:
 *   E-Mail, IPv4/IPv6, MAC, Telefonnummer, IBAN, Kartennummer (Luhn),
 *   Benutzernamen (Felder user/username/login/account und "user=…"),
 *   Hostnamen/Domains. Gleiche Werte bekommen innerhalb EINER Anfrage dasselbe
 *   Pseudonym (<ip-1>, <user-2>, …); die Zuordnung wird nirgends gespeichert.
 */

const net = require('net');
const sredact = require('../sentinel/redact');

const MARK = '[REDACTED]';
const SECRET_KEY_RE = /pass(word|wd)?|secret|token|api[_-]?key|apikey|private[_-]?key|cookie|authorization|session|credential|bearer|^key$/i;
const USER_KEY_RE = /^(user(name)?|login|account|owner|uid|email|mail)$/i;
const MAX_DEPTH = 6;
const MAX_KEYS = 60;
const MAX_ITEMS = 50;
const MAX_STRING = 500;

const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g;
const IPV4_RE = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
// Kandidaten mit mindestens zwei Doppelpunkten; ob es wirklich IPv6 ist, entscheidet net.isIP.
const IPV6_CAND_RE = /(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[A-Za-z0-9]+)?(?![0-9A-Za-z:])/g;
const MAC_RE = /\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b/g;
const CARD_RE = /\b(?:\d[ -]?){13,19}\b/g;
const PHONE_RE = /(?<![\w.])\+?\d{1,3}[ ./-]?\(?\d{2,5}\)?[ ./-]?\d{3,4}[ ./-]?\d{2,6}(?![\w.])/g;
// Benutzernamen: "user=alice", "username: bob", "invalid user eve", "for root from …" (sshd)
const USER_KV_RE = /\b(user(?:name)?|login|account|owner)(\s*[=:]\s*)([^\s,;"'<>]{1,64})/gi;
const USER_INVALID_RE = /\b(invalid user\s+)([^\s,;"'<>]{1,64})/gi;
const USER_FOR_RE = /\b(for\s+)(?!invalid\b)([^\s,;"'<>]{1,64})(?=\s+from\b)/gi;
const USER_SUDO_RE = /\b(sudo:\s+|su:\s+\(to\s+|session opened for user\s+|session closed for user\s+)([^\s,;"'<>)]{1,64})/gi;
const HOST_RE = /\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})\b/g;
const KEEP_HOSTS = new Set(['servnix']);
const FILE_EXT = new Set(['log', 'js', 'cjs', 'mjs', 'json', 'conf', 'cfg', 'txt', 'sh', 'py', 'service', 'socket', 'sock', 'pid', 'db', 'gz', 'yml', 'yaml', 'xml', 'html', 'css', 'md', 'ini', 'pem', 'crt', 'key', 'csr', 'tmp', 'bak', 'php', 'env', 'lock', 'ndjson', 'sql', 'tar', 'zip', 'jpg', 'png', 'svg']);
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function luhn(digits) {
  let sum = 0; let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}

function createPseudonymizer() {
  const maps = new Map();
  const counts = {};
  return {
    pseudo(kind, value) {
      const k = `${kind}:${value}`;
      if (!maps.has(k)) { counts[kind] = (counts[kind] || 0) + 1; maps.set(k, `<${kind}-${counts[kind]}>`); }
      return maps.get(k);
    },
    counts,
  };
}

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function redactKnown(text, known) {
  let out = text;
  for (const k of known) if (k && out.includes(k)) out = out.split(k).join(`${MARK}:configured-key`);
  return out;
}

function piiString(s, ps) {
  let out = s;
  out = out.replace(EMAIL_RE, (m) => ps.pseudo('email', m.toLowerCase()));
  const u = (pre, v) => `${pre}${ps.pseudo('user', v.toLowerCase())}`;
  out = out.replace(USER_KV_RE, (m, k, sep, v) => u(`${k}${sep}`, v));
  out = out.replace(USER_INVALID_RE, (m, pre, v) => u(pre, v));
  out = out.replace(USER_FOR_RE, (m, pre, v) => (v.startsWith('<') ? m : u(pre, v)));
  out = out.replace(USER_SUDO_RE, (m, pre, v) => u(pre, v));
  out = out.replace(IPV6_CAND_RE, (m) => (net.isIP(m.split('%')[0]) === 6 ? ps.pseudo('ip', m.split('%')[0].toLowerCase()) : m));
  out = out.replace(IPV4_RE, (m) => ps.pseudo('ip', m));
  out = out.replace(MAC_RE, (m) => ps.pseudo('mac', m.toLowerCase()));
  out = out.replace(IBAN_RE, (m) => ps.pseudo('iban', m.replace(/ /g, '')));
  out = out.replace(CARD_RE, (m) => { const d = m.replace(/[ -]/g, ''); return d.length >= 13 && d.length <= 19 && luhn(d) ? ps.pseudo('card', d) : m; });
  out = out.replace(PHONE_RE, (m) => (m.replace(/\D/g, '').length >= 8 ? ps.pseudo('phone', m.replace(/\D/g, '')) : m));
  out = out.replace(HOST_RE, (m) => {
    const low = m.toLowerCase();
    if (KEEP_HOSTS.has(low) || /^\d+(\.\d+)+$/.test(m) || FILE_EXT.has(low.split('.').pop())) return m;
    return ps.pseudo('host', low);
  });
  return out;
}

function cleanString(value, { strict, known, ps, maxLen }) {
  let s = sredact.sanitizeUntrusted(value, 4000);
  s = redactKnown(s, known);
  s = sredact.redactSecrets(s);
  if (strict) s = piiString(s, ps);
  if (s.length > maxLen) s = s.slice(0, maxLen - 12) + '…[truncated]';
  return s;
}

/**
 * @param {*} value         beliebige Struktur (nur JSON-artige Werte)
 * @param {object} o
 * @param {'strict'|'standard'} [o.mode]
 * @param {string[]} [o.knownSecrets]
 * @param {number} [o.maxChars]   Obergrenze fuer das serialisierte Ergebnis
 * @returns {{ value:*, truncated:boolean, pseudonyms:object }}
 */
function sanitizeForAi(value, { mode = 'strict', knownSecrets = [], maxChars = 12000 } = {}) {
  const strict = mode !== 'standard';
  const ps = createPseudonymizer();
  const known = (knownSecrets || []).filter((k) => typeof k === 'string' && k.length >= 8);
  const opts = { strict, known, ps, maxLen: MAX_STRING };

  const walk = (v, depth, keyName) => {
    if (v === null || v === undefined) return null;
    if (typeof v === 'boolean') return v;
    if (typeof v === 'number') return Number.isFinite(v) ? v : null;
    if (typeof v === 'bigint') return null;
    if (Buffer.isBuffer(v)) v = v.toString('utf8');
    if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
    if (typeof v === 'string') {
      if (keyName && SECRET_KEY_RE.test(keyName)) return MARK;
      if (strict && keyName && USER_KEY_RE.test(keyName) && v) return ps.pseudo(/mail/i.test(keyName) ? 'email' : 'user', v.toLowerCase());
      return cleanString(v, opts);
    }
    if (depth >= MAX_DEPTH) return '[depth-limit]';
    if (Array.isArray(v)) return v.slice(0, MAX_ITEMS).map((x) => walk(x, depth + 1, keyName));
    if (typeof v === 'object') {
      const out = {};
      for (const k of Object.keys(v).slice(0, MAX_KEYS)) {
        if (UNSAFE_KEYS.has(k)) continue;
        const safeKey = cleanString(k, { ...opts, strict: false, maxLen: 64 });
        if (UNSAFE_KEYS.has(safeKey)) continue;
        out[safeKey] = SECRET_KEY_RE.test(k) && v[k] !== null && typeof v[k] !== 'boolean' && typeof v[k] !== 'number' ? MARK : walk(v[k], depth + 1, k);
      }
      return out;
    }
    return null;
  };

  let out = walk(value, 0, null);
  let truncated = false;
  let json = JSON.stringify(out);
  if (json.length > maxChars) {
    truncated = true;
    // Grob kuerzen: Arrays von hinten verkleinern, bis es passt.
    const shrink = (v) => {
      if (Array.isArray(v)) return v.slice(0, Math.max(1, Math.floor(v.length / 2))).map(shrink);
      if (v && typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = shrink(x); return o; }
      if (typeof v === 'string' && v.length > 120) return v.slice(0, 108) + '…[truncated]';
      return v;
    };
    for (let i = 0; i < 6 && json.length > maxChars; i++) { out = shrink(out); json = JSON.stringify(out); }
    if (json.length > maxChars) out = { truncated: true, note: 'input-too-large' };
  }
  return { value: out, truncated, pseudonyms: { ...ps.counts } };
}

/** Schwaerzt einen einzelnen Text fuer Fehlermeldungen/Logs (ohne PII-Pseudonyme). */
function redactText(text, knownSecrets = []) {
  return sredact.redactSecrets(redactKnown(String(text == null ? '' : text), (knownSecrets || []).filter((k) => typeof k === 'string' && k.length >= 8))).slice(0, 500);
}

module.exports = { sanitizeForAi, redactText, MARK, _escapeRe: escapeRe };
