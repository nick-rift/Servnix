'use strict';

/**
 * reachability.js – Erreichbarkeitspruefung vor und nach einer Aenderung
 * (Etappe 4, Healthcheck des Freigabe-Workflows).
 *
 * Geprueft werden (nur lesend, kurze Timeouts):
 *   website   HTTP(S) auf AVAILABILITY_URL bzw. SCAN_TARGET_URL (nicht
 *             konfiguriert -> not_configured, nie ein vorgetaeuschtes "ok")
 *   dashboard HTTP auf http://127.0.0.1:<PORT>/api/health
 *   ssh       TCP-Verbindung auf 127.0.0.1:<SSH-Port>
 *   mail      TCP-Verbindung auf jeden Mail-Port (25, 110, 143, 465, 587, 993,
 *             995, 4190 bzw. REACHABILITY_MAIL_PORTS); nur Ports, die VORHER
 *             erreichbar waren, zaehlen nachher
 *
 * compare(before, after): Fehlschlag nur, wenn ein Dienst VORHER erreichbar
 * war und NACHHER nicht mehr ("Regression"). Was vorher schon nicht lief oder
 * nicht konfiguriert ist, ist kein Grund fuer ein Rollback – wird aber ehrlich
 * ausgewiesen.
 *
 * Grenzen (dokumentiert): lokale Pruefungen zeigen, dass die Dienste lokal
 * antworten. Ob ein entfernter Client sie erreicht, beweist das nicht; das
 * deckt der Pre-Apply-Guard ab (Admin-/Allowlist-/LAN-IPs werden nie gesperrt).
 */

const net = require('net');
const { MAIL_PORTS } = require('./sentinel/safety');

const OK = 'ok';
const DOWN = 'down';
const NOT_CONFIGURED = 'not_configured';

function tcpProbe(host, port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    let done = false;
    const s = net.connect({ host, port });
    const finish = (ok, error) => { if (done) return; done = true; try { s.destroy(); } catch { /* egal */ } resolve({ ok, error: error || null }); };
    s.setTimeout(timeoutMs, () => finish(false, 'timeout'));
    s.once('connect', () => finish(true));
    s.once('error', (e) => finish(false, e && e.code ? e.code : 'error'));
  });
}

async function httpProbe(url, timeoutMs = 4000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, redirect: 'manual' });
    try { await res.arrayBuffer(); } catch { /* Body egal */ }
    return { ok: res.status < 500, status: res.status, error: null };
  } catch (e) {
    return { ok: false, status: null, error: e && e.name === 'AbortError' ? 'timeout' : 'connection-failed' };
  } finally { clearTimeout(timer); }
}

function safeUrl(u) {
  try { const x = new URL(u); return `${x.protocol}//${x.host}${x.pathname}`; } catch { return null; }
}

function targets(env = process.env) {
  const site = env.AVAILABILITY_URL || env.SCAN_TARGET_URL || '';
  const port = Number(env.PORT || 3000) || 3000;
  const ssh = Number(env.SSH_PORT || env.GUARD_SSH_PORT || env.SERVNIX_SSH_PORT || 22) || 22;
  const mail = String(env.REACHABILITY_MAIL_PORTS || '').trim()
    ? String(env.REACHABILITY_MAIL_PORTS).split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n > 0 && n < 65536)
    : MAIL_PORTS;
  return {
    website: /^https?:\/\//i.test(site) ? site : null,
    dashboard: `http://127.0.0.1:${port}/api/health`,
    sshPort: ssh,
    mailPorts: [...new Set(mail)],
  };
}

/**
 * Momentaufnahme. probes: { http(url), tcp(host, port) } (fuer Tests injizierbar).
 * -> { at, website, dashboard, ssh, mail: { <port>: {status} } }
 */
async function snapshot({ env = process.env, probes = {} } = {}) {
  const http = probes.http || ((u) => httpProbe(u));
  const tcp = probes.tcp || ((h, p) => tcpProbe(h, p));
  const t = targets(env);
  const st = (r) => (r && r.ok ? OK : DOWN);
  const [website, dashboard, ssh, ...mail] = await Promise.all([
    t.website ? http(t.website).then((r) => ({ status: st(r), url: safeUrl(t.website), httpStatus: r.status ?? null, error: r.error || null }))
      : Promise.resolve({ status: NOT_CONFIGURED, url: null }),
    http(t.dashboard).then((r) => ({ status: st(r), httpStatus: r.status ?? null, error: r.error || null })),
    tcp('127.0.0.1', t.sshPort).then((r) => ({ status: st(r), port: t.sshPort, error: r.error || null })),
    ...t.mailPorts.map((p) => tcp('127.0.0.1', p).then((r) => ({ port: p, status: st(r) }))),
  ]);
  const mailMap = {};
  for (const m of mail) mailMap[m.port] = { status: m.status };
  return { at: new Date().toISOString(), website, dashboard, ssh, mail: mailMap };
}

/** Regressionen zwischen zwei Momentaufnahmen. */
function compare(before, after) {
  const regressions = [];
  const unchecked = [];
  for (const k of ['website', 'dashboard', 'ssh']) {
    const b = before && before[k]; const a = after && after[k];
    if (!b || b.status !== OK) { unchecked.push(`${k}:${b ? b.status : 'unknown'}`); continue; }
    if (!a || a.status !== OK) regressions.push(k);
  }
  for (const [port, b] of Object.entries((before && before.mail) || {})) {
    if (b.status !== OK) continue; // Mail-Port lief vorher nicht -> nicht bewertet
    const a = after && after.mail && after.mail[port];
    if (!a || a.status !== OK) regressions.push(`mail:${port}`);
  }
  return { ok: regressions.length === 0, regressions, unchecked };
}

module.exports = { snapshot, compare, targets, tcpProbe, httpProbe, OK, DOWN, NOT_CONFIGURED };
