'use strict';

/**
 * sentinel/parsers.js - Rohzeilen/Datensaetze -> normalisierte Sentinel-Events.
 *
 * Grundregeln:
 *   - Zeitstempel kommen aus journald (__REALTIME_TIMESTAMP) oder werden aus der
 *     Zeile gelesen. Zeilen OHNE lesbaren Zeitstempel werden NICHT gezaehlt,
 *     sondern als "skippedNoTimestamp" ausgewiesen (senkt die Quellenqualitaet).
 *   - Zeitstempel in der Zukunft (> 5 min) werden verworfen (Uhrversatz oder
 *     gefaelschte Zeilen sollen keine Erkennung ausloesen).
 *   - Alle Textfelder laufen ueber eventModel.makeEvent -> bereinigt, geschwaerzt,
 *     als untrusted markiert.
 *   - Bestehende reine Funktionen werden wiederverwendet (Syslog-/dmesg-
 *     Zeitstempel aus intrusionDetection.js, Musterkennzeichnung aus
 *     webAttackDetection.js).
 */

const { makeEvent } = require('./eventModel');
const { parseSyslogTimestamp, parseDmesgTimestamp } = require('../intrusionDetection');
const { classifyLine } = require('../webAttackDetection');

const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;
const SCAN_TAG = 'servnix-scan-attempt';

/* ------------------------------------------------------------- Zeitstempel */

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

/** nginx/apache: "31/Dec/2026:15:09:01 +0100" -> ms */
function parseClfTime(s) {
  const m = /^(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(String(s || ''));
  if (!m || MONTHS[m[2]] === undefined) return null;
  const utc = Date.UTC(Number(m[3]), MONTHS[m[2]], Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  const offMin = (Number(m[8]) * 60 + Number(m[9])) * (m[7] === '+' ? 1 : -1);
  return utc - offMin * 60000;
}

/** Zeitstempel einer Zeile bestimmen: journald > Syslog/RFC3339 in der Zeile. */
function lineTime(line, nowMs) {
  if (Number.isFinite(line.at) && line.at > 0) return line.at;
  return parseSyslogTimestamp(String(line.text || ''), new Date(nowMs));
}

function plausible(at, nowMs) {
  return Number.isFinite(at) && at > 0 && at <= nowMs + FUTURE_TOLERANCE_MS;
}

/* ------------------------------------------------------------------- sshd */

// WICHTIG (Spoofing-Schutz): Der Benutzername ist vom Angreifer gewaehlt und kann
// selbst " from 1.2.3.4 port 1" enthalten. Die ECHTE Quell-IP steht immer am
// Zeilenende ("from <ip> port <n> ssh2 [preauth]"). Deshalb sind alle Muster am
// Ende verankert und der Benutzername wird gierig (.*) gelesen - so kann ein
// praeparierter Benutzername nie eine fremde IP (z. B. die des Admins) belasten.
const SSH_TAIL = ' (\\S+) port (\\d+)(?: ssh2)?(?: \\[preauth\\])?\\s*$';
// Harte Fehlversuche (wie Guard): jeder zaehlt.
const SSH_HARD = new RegExp(`Failed (?:password|keyboard-interactive(?:/pam)?|none) for (invalid user )?(.*) from${SSH_TAIL}`);
// Weiche Indizien (wie Guard): zaehlen nur einmal pro Verbindung ohne harten Fehlversuch.
const SSH_INVALID = new RegExp(`Invalid user (.*) from${SSH_TAIL}`);
const SSH_SOFT_CLOSED = new RegExp(`(?:Connection closed by|Disconnected from) (?:invalid|authenticating) user (.*)${SSH_TAIL}`);
const SSH_SOFT_MAX = new RegExp(`maximum authentication attempts exceeded for (?:invalid user )?(.*) from${SSH_TAIL}`);

function parseSshdLine(line, nowMs) {
  const text = String(line.text || '');
  let m = SSH_HARD.exec(text);
  if (m) return { kind: 'ssh-auth-failure', user: m[2], ip: m[3], port: m[4], tags: m[1] ? ['hard', 'invalid-user'] : ['hard'] };
  m = SSH_INVALID.exec(text);
  if (m) return { kind: 'ssh-invalid-user', user: m[1], ip: m[2], port: m[3], tags: ['soft', 'invalid-user'] };
  m = SSH_SOFT_CLOSED.exec(text) || SSH_SOFT_MAX.exec(text);
  if (m) return { kind: 'ssh-auth-failure', user: m[1], ip: m[2], port: m[3], tags: ['soft'] };
  return null;
}

/* ------------------------------------------------------- PAM (sudo/su/login) */

// Genau EINE Zeile je Fehlversuch zaehlen: die PAM-Zeile. Zusammenfassungen
// ("3 incorrect password attempts", "FAILED SU") werden ignoriert, sonst
// wuerde doppelt gezaehlt.
const PAM_FAIL = /pam_[a-z0-9_]+\((sudo|su|su-l|login|sudo-i):auth\): authentication failure;(.*)$/;

function kv(rest, key) {
  const m = new RegExp(`(?:^|\\s)${key}=(\\S*)`).exec(rest);
  return m && m[1] ? m[1] : null;
}

function parseAuthLine(line) {
  const m = PAM_FAIL.exec(String(line.text || ''));
  if (!m) return null;
  const svc = m[1].startsWith('sudo') ? 'sudo' : m[1].startsWith('su') ? 'su' : 'login';
  const rest = m[2] || '';
  const actor = kv(rest, 'ruser') || kv(rest, 'logname');
  const target = kv(rest, 'user');
  const rhost = kv(rest, 'rhost');
  return {
    kind: svc === 'sudo' ? 'sudo-auth-failure' : 'pam-auth-failure',
    user: actor || target || null, targetUser: target, ip: rhost, service: svc,
  };
}

/* ------------------------------------------------------ nftables-Scan-Log */

function parseScanLine(line) {
  const text = String(line.text || '');
  if (!text.includes(SCAN_TAG)) return null;
  const src = /SRC=([0-9a-fA-F:.]+)/.exec(text);
  const dpt = /DPT=(\d+)/.exec(text);
  const proto = /PROTO=([A-Za-z0-9]+)/.exec(text);
  if (!src || !dpt) return null;
  return { kind: 'scan-attempt', ip: src[1], dstPort: Number(dpt[1]), proto: proto ? proto[1] : null };
}

/* ------------------------------------------------------- Web-Access-Log */

// IP - user [zeit] "request" status bytes "referer" "user-agent"
const CLF = /^(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;

const REASON_TAGS = {
  'Exploit-Sondierung sensibler Pfad': 'sensitive-path',
  'SQL-Injection-Muster': 'sqli',
  'XSS-Muster': 'xss',
  'Path-Traversal-Muster': 'traversal',
  'bekannter Scanner-User-Agent': 'scanner-ua',
};

function parseNginxLine(line) {
  const text = String(line.text || '');
  const m = CLF.exec(text);
  if (!m) return null;
  const at = parseClfTime(m[2]);
  const req = m[3];
  const parts = req.split(' ');
  let method = 'INVALID';
  let path = req;
  if (parts.length === 3 && /^[A-Za-z]{1,16}$/.test(parts[0]) && /^HTTP\/\d/.test(parts[2])) {
    method = parts[0];
    path = parts[1];
  } else if (req === '-' || req === '') {
    path = '';
  }
  const hit = classifyLine(text);
  const tags = hit ? hit.reasons.map((r) => REASON_TAGS[r]).filter(Boolean) : [];
  return { at, kind: 'http-request', ip: m[1], method, path, status: Number(m[4]), userAgent: m[7] == null ? '' : m[7], tags };
}

/* ------------------------------------------------------------ Mail */

const POSTFIX_SASL = /postfix\/[a-z]+\[\d+\]: warning: [^\[\s]*\[([0-9a-fA-F:.]+)\]: SASL (\S+) authentication failed/;
const DOVECOT_AUTH = /dovecot(?:\[\d+\])?: (imap|pop3|submission|managesieve)-login: (?:Disconnected|Aborted login)[^(]*\(auth failed, (\d+) attempts?[^)]*\):(.*)$/;

function parseMailLine(line) {
  const text = String(line.text || '');
  let m = POSTFIX_SASL.exec(text);
  if (m) return { kind: 'mail-auth-failure', ip: m[1], service: 'postfix', tool: `sasl-${m[2].toLowerCase()}`, weight: 1 };
  m = DOVECOT_AUTH.exec(text);
  if (m) {
    const rest = m[3] || '';
    // Spoofing-Schutz: user=<...> (vom Angreifer gewaehlt) steht VOR rip= und
    // koennte selbst "rip=..." enthalten -> immer das LETZTE rip= nehmen.
    const rips = [...rest.matchAll(/(?:^|[\s,])rip=([0-9a-fA-F:.]+)/g)];
    const ip = rips.length ? rips[rips.length - 1][1] : null;
    const user = (/user=<([^>]*)>/.exec(rest) || [])[1] || null;
    return { kind: 'mail-auth-failure', ip, user, service: 'dovecot', tool: m[1], weight: Math.max(1, Math.min(1000, Number(m[2]) || 1)) };
  }
  return null;
}

/* ---------------------------------------------------------- Dispatcher */

function emptyStats() {
  return { lines: 0, parsed: 0, unmatched: 0, skippedNoTimestamp: 0, skippedFuture: 0 };
}

/**
 * Wandelt eine Quelle (aus sources.collect) in Events um.
 * Rueckgabe: { events, stats, quality } - quality sinkt auf <= 0.85, wenn Zeilen
 * ohne Zeitstempel uebersprungen werden mussten.
 */
function parseSource(src, nowMs) {
  const stats = emptyStats();
  const events = [];
  if (!src || src.status !== 'available') return { events, stats, quality: src ? src.quality : 0 };

  const push = (ev) => { if (ev) { events.push(ev); stats.parsed++; } };

  if (src.id === 'dashboard-auth') {
    for (const r of src.records || []) {
      stats.lines++;
      if (!plausible(r.at, nowMs)) { stats.skippedFuture++; continue; }
      push(makeEvent({ source: 'dashboard-auth', kind: 'dashboard-login-failure', at: r.at, sourceIp: r.sourceIp, user: r.user, service: 'dashboard', raw: `auth-login-failure user=${r.user || '?'}` }));
    }
    return { events, stats, quality: src.quality };
  }

  for (const line of src.lines || []) {
    stats.lines++;
    let p = null;
    let at = null;
    switch (src.id) {
      case 'sshd':
        p = parseSshdLine(line, nowMs);
        if (p) at = lineTime(line, nowMs);
        if (p) p.service = 'ssh';
        break;
      case 'auth':
        p = parseAuthLine(line);
        if (p) at = lineTime(line, nowMs);
        break;
      case 'kernel-scan':
        p = parseScanLine(line);
        if (p) at = Number.isFinite(line.at) && line.at > 0 ? line.at : parseDmesgTimestamp(String(line.text || ''));
        if (p) p.service = 'firewall';
        break;
      case 'nginx':
        p = parseNginxLine(line);
        if (p) { at = p.at; p.service = 'web'; }
        break;
      case 'mail':
        p = parseMailLine(line);
        if (p) at = lineTime(line, nowMs);
        break;
      default:
        p = null;
    }
    if (!p) { stats.unmatched++; continue; }
    if (at == null) { stats.skippedNoTimestamp++; continue; }
    if (!plausible(at, nowMs)) { stats.skippedFuture++; continue; }
    push(makeEvent({
      source: src.id,
      kind: p.kind,
      at,
      sourceIp: p.ip || null,
      user: p.user,
      service: p.service || null,
      attrs: {
        port: p.port, dstPort: p.dstPort, proto: p.proto, method: p.method, path: p.path,
        status: p.status, userAgent: p.userAgent, tags: p.tags, tool: p.tool, weight: p.weight,
        targetUser: p.targetUser,
      },
      raw: line.text,
    }));
  }
  const quality = stats.skippedNoTimestamp > 0 ? Math.min(src.quality, 0.85) : src.quality;
  return { events, stats, quality };
}

/** Alle Quellen auf einmal. */
function parseAll(sourceResults, nowMs) {
  const events = [];
  const stats = {};
  const quality = {};
  for (const [id, src] of Object.entries(sourceResults || {})) {
    if (!src || src.kind === 'snapshot') continue;
    const r = parseSource(src, nowMs);
    events.push(...r.events);
    stats[id] = r.stats;
    quality[id] = r.quality;
  }
  return { events, stats, quality };
}

module.exports = {
  parseAll, parseSource,
  parseSshdLine, parseAuthLine, parseScanLine, parseNginxLine, parseMailLine, parseClfTime, lineTime,
  FUTURE_TOLERANCE_MS,
};
