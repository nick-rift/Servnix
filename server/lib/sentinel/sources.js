'use strict';

/**
 * sentinel/sources.js - Collector-Adapter des Sentinel.
 *
 * Jeder Adapter liest GENAU EINE Quelle, nur lesend und begrenzt, und meldet
 * ehrlich ihren Zustand:
 *
 *   available       Quelle gelesen (auch "0 Treffer" ist ein echtes Ergebnis)
 *   not_configured  Quelle ist nicht eingerichtet (z. B. kein Mail-Log angegeben,
 *                   keine Baseline, kein externes Pruefziel)
 *   unavailable     Quelle existiert nicht oder ist ohne Rechte nicht lesbar
 *
 * Es werden NIE Daten erfunden. Fehlt eine Quelle, gibt es keine Zeilen - und
 * der Status sagt warum.
 *
 * Ergebnisform:
 *   { id, status, reason, origin, quality, kind: 'lines'|'records'|'snapshot',
 *     lines?: [{ text, at }],   // at = ms (journald) oder null (Parser liest Zeitstempel)
 *     records?: [...], snapshot?: {...}, warnings: [], cached?: true }
 *
 * Alle Abhaengigkeiten (exec, fs, network, …) sind injizierbar -> testbar ohne
 * Systemzugriff.
 */

const SCAN_TAG = 'servnix-scan-attempt';
const DEFAULT_AUTH_LOGS = ['/var/log/auth.log', '/var/log/secure'];
const DEFAULT_NGINX_LOGS = ['/var/log/nginx/access.log'];
const TAIL_BYTES = 2 * 1024 * 1024; // je Datei max. die letzten 2 MB

/* ------------------------------------------------------------------ helpers */

function envInt(env, name, fallback) {
  const v = Number(env[name]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

function envList(env, name) {
  return String(env[name] || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function result(id, status, extra = {}) {
  return { id, status, reason: null, origin: null, quality: 1, kind: 'lines', lines: [], warnings: [], ...extra };
}

function lastN(arr, n) {
  return arr.length > n ? arr.slice(arr.length - n) : arr;
}

/** journalctl ohne Rechte liefert leeres stdout + Hinweis auf stderr (kein Exit-Code). */
function journalUsable(res) {
  if (!res || !res.ok) return false;
  return !/not seeing messages from other users|No journal files were opened|Permission denied/i.test(res.stderr || '');
}

/**
 * Liest journald im JSON-Format. Zeitstempel kommen aus __REALTIME_TIMESTAMP
 * (Mikrosekunden) -> keine Zeitstempel-Raterei.
 * Rueckgabe: null (nicht nutzbar) oder { lines, skipped }.
 */
async function readJournal(run, args, { maxLines, filter } = {}) {
  const res = await run('journalctl', ['-q', '--no-pager', '-o', 'json', ...args], { timeout: 20000 });
  if (!journalUsable(res)) return null;
  const lines = [];
  let skipped = 0;
  for (const raw of String(res.stdout || '').split('\n')) {
    if (!raw) continue;
    let obj;
    try { obj = JSON.parse(raw); } catch { skipped++; continue; }
    let text = obj.MESSAGE;
    if (Array.isArray(text)) text = Buffer.from(text.filter((n) => Number.isInteger(n))).toString('utf8');
    text = text == null ? '' : String(text);
    const us = Number(obj.__REALTIME_TIMESTAMP);
    const at = Number.isFinite(us) && us > 0 ? Math.floor(us / 1000) : null;
    const ident = obj.SYSLOG_IDENTIFIER ? String(obj.SYSLOG_IDENTIFIER) : '';
    if (filter && !filter(text, ident)) continue;
    lines.push({ text, at, ident });
  }
  return { lines: lastN(lines, maxLines), skipped, truncated: lines.length > maxLines };
}

/** Liest die letzten Zeilen einer Datei (max. TAIL_BYTES). null = fehlt/nicht lesbar. */
function readTail(fsImpl, filePath, maxLines) {
  try {
    if (!fsImpl.existsSync(filePath)) return { missing: true };
    const stat = fsImpl.statSync(filePath);
    const size = Math.min(stat.size, TAIL_BYTES);
    const buf = Buffer.alloc(size);
    const fd = fsImpl.openSync(filePath, 'r');
    try { fsImpl.readSync(fd, buf, 0, size, Math.max(0, stat.size - size)); } finally { fsImpl.closeSync(fd); }
    let lines = buf.toString('utf8').split('\n');
    if (stat.size > size) lines = lines.slice(1); // erste Zeile ist evtl. angeschnitten
    lines = lines.filter(Boolean);
    return { lines: lastN(lines, maxLines), truncated: lines.length > maxLines };
  } catch (err) {
    return { error: err.code === 'EACCES' ? 'keine Leserechte' : (err.message || 'nicht lesbar') };
  }
}

/** Liest mehrere Dateien; gibt { lines, read: [...], missing: [...], errors: [...] } zurueck. */
function readFiles(fsImpl, files, maxLines, filter) {
  const out = { lines: [], read: [], missing: [], errors: [] };
  for (const f of files) {
    const r = readTail(fsImpl, f, maxLines);
    if (r.missing) { out.missing.push(f); continue; }
    if (r.error) { out.errors.push(`${f}: ${r.error}`); continue; }
    out.read.push(f);
    for (const text of r.lines) if (!filter || filter(text)) out.lines.push({ text, at: null, file: f });
  }
  out.lines = lastN(out.lines, maxLines);
  return out;
}

/** Ergebnis-Cache fuer langsame Quellen (z. B. Drift alle 10 min, Webchecks alle 5 min). */
async function cached(ctx, id, intervalSec, fn) {
  const st = ctx.state || {};
  st.cache = st.cache || {};
  const hit = st.cache[id];
  if (hit && ctx.now - hit.at < intervalSec * 1000) return { ...hit.result, cached: true };
  const res = await fn();
  st.cache[id] = { at: ctx.now, result: res };
  return res;
}

function isLocalHost(host) {
  const h = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.endsWith('.localhost') || h === '0.0.0.0';
}

/* ------------------------------------------------------------------ Quellen */

/** SSH-Logins (sshd + sshd-session seit OpenSSH 9.8). */
async function sshd(ctx) {
  const { run, fs } = ctx.deps;
  const min = ctx.lookbackMin.sshd;
  const j = await readJournal(run, ['-t', 'sshd', '-t', 'sshd-session', '--since', `-${min}min`], { maxLines: ctx.maxLines });
  if (j) {
    return result('sshd', 'available', { origin: 'journalctl', quality: 1, lines: j.lines,
      warnings: j.truncated ? [`Auf ${ctx.maxLines} Zeilen begrenzt`] : [] });
  }
  const files = envList(ctx.env, 'SENTINEL_AUTH_LOGS');
  const f = readFiles(fs, files.length ? files : DEFAULT_AUTH_LOGS, ctx.maxLines, (t) => /\bsshd(?:-session)?\[/.test(t) || /\bsshd(?:-session)?:/.test(t));
  if (f.read.length) {
    return result('sshd', 'available', { origin: f.read.join(','), quality: 0.85, lines: f.lines,
      warnings: ['journald ohne Rechte nicht lesbar - Fallback auf Logdatei', ...f.errors] });
  }
  return result('sshd', 'unavailable', {
    reason: `Keine SSH-Logquelle lesbar (journalctl ohne Rechte; ${(files.length ? files : DEFAULT_AUTH_LOGS).join(', ')} ${f.errors.length ? 'nicht lesbar' : 'fehlen'})`,
    warnings: f.errors,
  });
}

/** Lokale Authentifizierung: sudo, su, login (PAM). */
async function auth(ctx) {
  const { run, fs } = ctx.deps;
  const min = ctx.lookbackMin.auth;
  const j = await readJournal(run, ['-t', 'sudo', '-t', 'su', '-t', 'login', '--since', `-${min}min`], { maxLines: ctx.maxLines });
  if (j) return result('auth', 'available', { origin: 'journalctl', quality: 1, lines: j.lines });
  const files = envList(ctx.env, 'SENTINEL_AUTH_LOGS');
  const f = readFiles(fs, files.length ? files : DEFAULT_AUTH_LOGS, ctx.maxLines, (t) => /\b(?:sudo|su|login)(?:\[\d+\])?:/.test(t));
  if (f.read.length) {
    return result('auth', 'available', { origin: f.read.join(','), quality: 0.85, lines: f.lines,
      warnings: ['journald ohne Rechte nicht lesbar - Fallback auf Logdatei', ...f.errors] });
  }
  return result('auth', 'unavailable', { reason: 'Weder journald noch auth.log/secure lesbar', warnings: f.errors });
}

/** nftables-Kernel-Log der Servnix-Firewall (Tag servnix-scan-attempt). */
async function kernelScan(ctx) {
  const { run } = ctx.deps;
  const min = ctx.lookbackMin['kernel-scan'];
  const note = 'Setzt das Logging der Servnix-Firewall voraus (Tag servnix-scan-attempt).';
  const j = await readJournal(run, ['-k', '--since', `-${min}min`], { maxLines: ctx.maxLines, filter: (t) => t.includes(SCAN_TAG) });
  if (j) return result('kernel-scan', 'available', { origin: 'journalctl -k', quality: 1, lines: j.lines, note });
  const dm = await run('dmesg', ['-T'], { timeout: 10000 });
  if (dm && dm.ok) {
    const lines = String(dm.stdout || '').split('\n').filter((t) => t.includes(SCAN_TAG)).map((text) => ({ text, at: null }));
    return result('kernel-scan', 'available', { origin: 'dmesg', quality: 0.85, lines: lastN(lines, ctx.maxLines), note,
      warnings: ['journald -k ohne Rechte nicht lesbar - Fallback auf dmesg'] });
  }
  return result('kernel-scan', 'unavailable', { reason: 'Kernel-Log nicht lesbar (journalctl -k / dmesg ohne Rechte, ggf. kernel.dmesg_restrict)' });
}

/** Web-Access-Logs (nginx/apache Combined Log Format). */
async function nginx(ctx) {
  const { fs } = ctx.deps;
  const configured = envList(ctx.env, 'SENTINEL_NGINX_ACCESS_LOGS');
  const files = configured.length ? configured : DEFAULT_NGINX_LOGS;
  const f = readFiles(fs, files, ctx.maxLines);
  if (f.read.length) {
    return result('nginx', 'available', { origin: f.read.join(','), quality: 1, lines: f.lines,
      warnings: [...f.missing.map((m) => `${m} fehlt`), ...f.errors] });
  }
  if (!configured.length && !f.errors.length) {
    return result('nginx', 'not_configured', { reason: `Kein Web-Access-Log gefunden (${files.join(', ')}); Pfad mit SENTINEL_NGINX_ACCESS_LOGS setzen` });
  }
  return result('nginx', 'unavailable', { reason: `Web-Access-Log nicht lesbar: ${[...f.missing.map((m) => `${m} fehlt`), ...f.errors].join('; ')}` });
}

/** Mailserver-Logs (Postfix/Dovecot). Nur wenn ausdruecklich angegeben. */
async function mail(ctx) {
  const { fs } = ctx.deps;
  const files = envList(ctx.env, 'SENTINEL_MAIL_LOGS');
  if (!files.length) {
    return result('mail', 'not_configured', {
      reason: 'SENTINEL_MAIL_LOGS ist nicht gesetzt (Mailcow schreibt seine Logs im Docker-Container, nicht in eine Datei auf dem Host)',
    });
  }
  const f = readFiles(fs, files, ctx.maxLines);
  if (f.read.length) return result('mail', 'available', { origin: f.read.join(','), quality: 1, lines: f.lines, warnings: [...f.missing.map((m) => `${m} fehlt`), ...f.errors] });
  return result('mail', 'unavailable', { reason: `Mail-Log nicht lesbar: ${[...f.missing.map((m) => `${m} fehlt`), ...f.errors].join('; ')}` });
}

/**
 * Fehlgeschlagene Dashboard-Logins. Bevorzugt das Login-Protokoll mit
 * normalisierter Quell-IP (authFailures, Session- UND Basic-Modus, begrenzte
 * Aufbewahrung); sonst Fallback auf die Audit-Events (nur Session-Modus, ohne IP).
 */
async function dashboardAuth(ctx) {
  if (ctx.deps && typeof ctx.deps.authFailures === 'function') {
    const cutoff = ctx.now - ctx.lookbackMin['dashboard-auth'] * 60000;
    let rows;
    try { rows = await ctx.deps.authFailures(cutoff) || []; } catch (err) {
      return result('dashboard-auth', 'unavailable', { kind: 'records', records: [], reason: `Login-Protokoll nicht lesbar: ${err.message}` });
    }
    const records = [];
    for (const r of rows) {
      const at = Date.parse(r && r.at);
      if (!Number.isFinite(at) || at < cutoff || at > ctx.now) continue;
      records.push({ at, user: r.userKnown ? r.user : null, sourceIp: r.ip || null, eventId: null });
    }
    return result('dashboard-auth', 'available', { kind: 'records', records, origin: 'auth-failures', quality: 1 });
  }
  const mode = String(ctx.env.AUTH_MODE || 'basic').toLowerCase();
  if (mode !== 'session') {
    return result('dashboard-auth', 'not_configured', { kind: 'records', records: [],
      reason: 'Nur im Session-Modus (AUTH_MODE=session) werden Fehlversuche als Audit-Events gespeichert. Im Basic-Modus zaehlt der bestehende Login-Bruteforce-Schutz weiter im Speicher.' });
  }
  const cutoff = ctx.now - ctx.lookbackMin['dashboard-auth'] * 60000;
  let list;
  try { list = ctx.deps.events.list(2000) || []; } catch (err) {
    return result('dashboard-auth', 'unavailable', { kind: 'records', records: [], reason: `Audit-Events nicht lesbar: ${err.message}` });
  }
  const records = [];
  for (const e of list) {
    if (!e || e.type !== 'auth-login-failure') continue;
    const at = Date.parse(e.timestamp);
    if (!Number.isFinite(at) || at < cutoff || at > ctx.now) continue;
    const ev = Array.isArray(e.evidence) ? e.evidence : [];
    const u = ev.map(String).find((s) => s.startsWith('user='));
    records.push({ at, user: u ? u.slice(5) : null, sourceIp: e.sourceIp || null, eventId: e.eventId || null });
  }
  return result('dashboard-auth', 'available', { kind: 'records', records, origin: 'audit-events', quality: 1,
    warnings: records.length && records.every((r) => !r.sourceIp) ? ['Audit-Events enthalten keine Quell-IP - Gruppierung nach Benutzername'] : [] });
}

/** Live-Verbindungen (ss): SYN_RECV, Gesamtzahl, Top-Quellen. */
async function connections(ctx) {
  let conn;
  try { conn = await ctx.deps.network.connections(); } catch (err) {
    return result('connections', 'unavailable', { kind: 'snapshot', reason: `ss fehlgeschlagen: ${err.message}` });
  }
  if (!conn || !conn.available) return result('connections', 'unavailable', { kind: 'snapshot', reason: 'ss nicht verfuegbar' });
  return result('connections', 'available', { kind: 'snapshot', origin: 'ss -tan', quality: 0.9,
    snapshot: { at: ctx.now, synRecv: conn.states ? conn.states.synRecv || 0 : 0, total: conn.total || 0, talkers: Array.isArray(conn.talkers) ? conn.talkers : [] } });
}

/** Baseline-Drift (Nutzer, SSH-Keys, Dienste, Ports, Egress) - langsamer Takt, gecacht. */
async function drift(ctx) {
  const interval = envInt(ctx.env, 'SENTINEL_DRIFT_INTERVAL_SECONDS', 600);
  return cached(ctx, 'drift', interval, async () => {
    let d;
    try { d = await ctx.deps.baseline.diff(); } catch (err) {
      return result('drift', 'unavailable', { kind: 'snapshot', reason: `Baseline-Vergleich fehlgeschlagen: ${err.message}` });
    }
    if (!d || !d.hasBaseline) {
      return result('drift', 'not_configured', { kind: 'snapshot', snapshot: { categories: (d && d.categories) || {} },
        reason: 'Keine Baseline erfasst (Dashboard: „Baseline erfassen" bzw. POST /api/v1/baseline/capture)' });
    }
    return result('drift', 'available', { kind: 'snapshot', origin: 'baseline.diff', quality: 1,
      snapshot: { at: ctx.now, categories: d.categories || {} } });
  });
}

/** Fehlgeschlagene systemd-Units. */
async function failedUnits(ctx) {
  const { run, commandExists } = ctx.deps;
  if (commandExists && !(await commandExists('systemctl'))) {
    return result('failed-units', 'unavailable', { kind: 'snapshot', reason: 'systemctl nicht vorhanden' });
  }
  const r = await run('systemctl', ['list-units', '--state=failed', '--no-legend', '--no-pager', '--plain'], { timeout: 10000 });
  if (!r || !r.ok) return result('failed-units', 'unavailable', { kind: 'snapshot', reason: `systemctl fehlgeschlagen: ${(r && (r.stderr || r.error)) || 'unbekannt'}` });
  const units = String(r.stdout || '').split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((u) => u && /\.(service|socket|timer|mount|target|path)$/.test(u));
  return result('failed-units', 'available', { kind: 'snapshot', origin: 'systemctl --state=failed', quality: 1, snapshot: { at: ctx.now, units } });
}

/** HTTP-/TLS-Checks gegen ein ECHTES Pruefziel (nicht localhost). */
async function webchecks(ctx) {
  const url = String(ctx.env.AVAILABILITY_URL || ctx.env.SCAN_TARGET_URL || '').trim();
  let host = '';
  let https = false;
  try { if (url) { const u = new URL(url); host = u.hostname; https = u.protocol === 'https:'; } } catch { host = ''; }
  if (!url || !host) {
    return result('webchecks', 'not_configured', { kind: 'snapshot', reason: 'Kein Pruefziel gesetzt (AVAILABILITY_URL / SCAN_TARGET_URL)' });
  }
  if (isLocalHost(host)) {
    return result('webchecks', 'not_configured', { kind: 'snapshot',
      reason: `Pruefziel ist ${host} - ein Web-/TLS-Check gegen localhost ist nicht aussagekraeftig. Fuer dieses Scenario eine echte Adresse in AVAILABILITY_URL setzen.` });
  }
  const interval = envInt(ctx.env, 'SENTINEL_WEBCHECK_INTERVAL_SECONDS', 300);
  const st = ctx.state || {};
  st.webHistory = st.webHistory || [];
  return cached(ctx, 'webchecks', interval, async () => {
    const { checks } = ctx.deps;
    const [http, tls] = await Promise.all([
      checks.checkHttp(url, { source: 'sentinel' }),
      https ? checks.checkTls(host, 443, { tlsImpl: checks.tlsImpl, source: 'sentinel' }) : Promise.resolve({ name: 'tls', status: 'not_configured' }),
    ]);
    st.webHistory.push({ at: ctx.now, http: http.status, tls: tls.status, httpError: http.error || null, tlsError: tls.error || null });
    st.webHistory = lastN(st.webHistory, 6);
    return result('webchecks', 'available', { kind: 'snapshot', origin: `${url}`, quality: 1, snapshot: { at: ctx.now, url, history: st.webHistory.slice() } });
  });
}

const ADAPTERS = {
  sshd, auth, 'kernel-scan': kernelScan, nginx, mail, 'dashboard-auth': dashboardAuth,
  connections, drift, 'failed-units': failedUnits, webchecks,
};
const SOURCE_IDS = Object.keys(ADAPTERS);

/** Echte Abhaengigkeiten (lazy, damit Tests ohne Systemmodule laufen). */
function defaultDeps() {
  const exec = require('../exec');
  const monitor = require('../availabilityMonitor');
  return {
    run: exec.run,
    commandExists: exec.commandExists,
    fs: require('fs'),
    events: require('../events'),
    authFailures: (sinceMs) => require('../authFailures').list({ since: sinceMs, limit: 2000 }),
    network: require('../network'),
    baseline: require('../baseline'),
    checks: { ...require('../availabilityChecks'), tlsImpl: monitor.tlsImpl },
  };
}

/**
 * Liest die angeforderten Quellen. Eine fehlschlagende Quelle beeinflusst die
 * anderen nie. ctx: { now, env, deps, state, maxLines, lookbackMin: {id: min} }
 */
async function collect(ids, ctx) {
  const out = {};
  await Promise.all(ids.map(async (id) => {
    const adapter = ADAPTERS[id];
    if (!adapter) { out[id] = result(id, 'unavailable', { reason: 'unbekannte Quelle' }); return; }
    try {
      out[id] = await adapter(ctx);
    } catch (err) {
      out[id] = result(id, 'unavailable', { reason: `Quelle fehlgeschlagen: ${err && err.message ? err.message : err}` });
    }
  }));
  return out;
}

module.exports = {
  collect, defaultDeps, SOURCE_IDS, ADAPTERS, SCAN_TAG,
  // fuer Tests
  readJournal, readTail, journalUsable, isLocalHost,
};
