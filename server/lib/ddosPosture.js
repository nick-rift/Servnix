'use strict';

/**
 * ddosPosture.js – Etappe 10: ehrliche DDoS-/Verfuegbarkeits-Lage (nur lesend).
 *
 * Kein Cloudflare-Ersatz: Ein einzelner Server kann volumetrische Angriffe, die
 * seinen Internetanschluss fuellen, nicht abfangen. Dieses Modul zeigt, was lokal
 * messbar ist, und sagt deutlich, wenn kein vorgelagerter Schutz erkennbar ist.
 *
 * Gemessen (ohne Shell, ohne Aenderung):
 *   syncookies       /proc/sys/net/ipv4/tcp_syncookies, tcp_max_syn_backlog, somaxconn
 *   synRecv          Verbindungen im Zustand SYN_RECV (/proc/net/tcp, tcp6)
 *   conntrack        nf_conntrack_count / nf_conntrack_max
 *   connPerIp        ESTABLISHED-Verbindungen je entfernter IP (Top 5)
 *   reverseProxy     laeuft nginx/apache/caddy/haproxy (/proc/<pid>/comm)? nginx: limit_req/limit_conn
 *   opnsense         OPNsense-Anbindung konfiguriert?
 *   upstream         vorgelagerter CDN/WAF an den Antwort-Headern der Website erkannt?
 *   externalProbe    externe Erreichbarkeitspruefung (AVAILABILITY_PROBE_URL) eingerichtet?
 *
 * Empfehlungen sind Vorschlaege (auto:false). Keine Massnahme nimmt die Website
 * ohne manuelle Freigabe offline – dieses Modul fuehrt ueberhaupt nichts aus.
 */

const fsDefault = require('fs');
const path = require('path');

const OK = 'ok'; const WARN = 'warn'; const CRIT = 'crit'; const NC = 'not_configured'; const NA = 'unavailable';
const LIMITATION = 'Ein einzelner Server kann volumetrische DDoS-Angriffe, die den Internetanschluss auslasten, nicht abfangen. Dafuer braucht es einen vorgelagerten Anbieter (Provider, CDN, Scrubbing).';

// Erkennbare vorgelagerte Anbieter an Antwort-Headern (passiv, ohne API-Key)
const UPSTREAM = [
  { id: 'cloudflare', name: 'Cloudflare', test: (h) => h['cf-ray'] || /cloudflare/i.test(h.server || '') },
  { id: 'fastly', name: 'Fastly', test: (h) => h['x-served-by'] && /cache-/i.test(h['x-served-by']) || /fastly/i.test(h['x-cdn'] || '') },
  { id: 'akamai', name: 'Akamai', test: (h) => /akamai/i.test(h.server || '') || h['x-akamai-transformed'] },
  { id: 'cloudfront', name: 'Amazon CloudFront', test: (h) => h['x-amz-cf-id'] || /cloudfront/i.test(h.via || '') },
  { id: 'bunny', name: 'bunny.net', test: (h) => /bunnycdn/i.test(h.server || '') || h['cdn-pullzone'] },
  { id: 'sucuri', name: 'Sucuri WAF', test: (h) => h['x-sucuri-id'] || /sucuri/i.test(h.server || '') },
  { id: 'azure', name: 'Azure Front Door', test: (h) => h['x-azure-ref'] },
  { id: 'gcore', name: 'Gcore', test: (h) => /gcore/i.test(h.server || '') || h['x-id-fe'] },
];

function readNum(fs, f) { try { const v = Number(String(fs.readFileSync(f, 'utf8')).trim()); return Number.isFinite(v) ? v : null; } catch { return null; } }

/** /proc/net/tcp(6) -> { synRecv, established: Map<ip,count> } */
function parseTcp(text, v6 = false) {
  const out = { synRecv: 0, perIp: new Map() };
  for (const line of String(text || '').split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 4) continue;
    const st = f[3];
    if (st === '03') out.synRecv += 1;
    if (st === '01') {
      const ip = hexToIp(f[2].split(':')[0], v6);
      if (ip && !/^(127\.|::1$|0\.0\.0\.0$|::$)/.test(ip)) out.perIp.set(ip, (out.perIp.get(ip) || 0) + 1);
    }
  }
  return out;
}
function hexToIp(hex, v6) {
  if (!v6) {
    if (hex.length !== 8) return null;
    return [6, 4, 2, 0].map((i) => parseInt(hex.slice(i, i + 2), 16)).join('.');
  }
  if (hex.length !== 32) return null;
  const words = [];
  for (let i = 0; i < 32; i += 8) { const w = hex.slice(i, i + 8); words.push(w.slice(6, 8) + w.slice(4, 6), w.slice(2, 4) + w.slice(0, 2)); }
  const ip = words.map((w) => w.replace(/^0+(?=.)/, '')).join(':').toLowerCase();
  const m = /^0:0:0:0:0:ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ip);
  if (m) { const a = parseInt(m[1], 16); const b = parseInt(m[2], 16); return `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`; }
  return ip.replace(/(^|:)0(:0)+(:|$)/, '::');
}

function runningProcesses(fs) {
  const names = new Set();
  try {
    for (const d of fs.readdirSync('/proc')) {
      if (!/^\d+$/.test(d)) continue;
      try { names.add(String(fs.readFileSync(`/proc/${d}/comm`, 'utf8')).trim()); } catch { /* Prozess weg */ }
    }
  } catch { /* kein /proc */ }
  return names;
}

function nginxLimits(fs, dir = '/etc/nginx') {
  const found = { limitReq: false, limitConn: false, readable: false };
  const walk = (d, depth = 0) => {
    if (depth > 3) return;
    let entries = []; try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p, depth + 1);
      else if (/\.conf$|^default$|sites-enabled/.test(p) || e.isFile()) {
        try {
          const s = fs.readFileSync(p, 'utf8').replace(/#.*$/gm, ''); found.readable = true;
          if (/\blimit_req\s/.test(s)) found.limitReq = true;
          if (/\blimit_conn\s/.test(s)) found.limitConn = true;
        } catch { /* nicht lesbar */ }
      }
    }
  };
  walk(dir);
  return found;
}

async function detectUpstream(url, fetchImpl) {
  if (!url) return { status: NC, provider: null, detail: 'Keine Website-URL (AVAILABILITY_URL/SCAN_TARGET_URL) eingerichtet – vorgelagerter Schutz nicht pruefbar.' };
  let host;
  try { host = new URL(url).hostname; } catch { return { status: NC, provider: null, detail: 'Website-URL ungueltig.' }; }
  if (/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|^\[?::1\]?$/.test(host)) {
    return { status: NA, provider: null, detail: `Die Website-URL zeigt auf eine lokale Adresse (${host}); ein vorgelagerter Anbieter ist so nicht erkennbar.` };
  }
  try {
    const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetchImpl(url, { method: 'HEAD', redirect: 'manual', signal: ctrl.signal });
    clearTimeout(t);
    const h = {}; for (const [k, v] of res.headers) h[k.toLowerCase()] = v;
    const hit = UPSTREAM.find((u) => { try { return Boolean(u.test(h)); } catch { return false; } });
    return hit
      ? { status: OK, provider: hit.name, detail: `Vorgelagerter Anbieter erkannt: ${hit.name} (an den Antwort-Headern). Ob dessen DDoS-Schutz aktiv und ausreichend ist, kann Servnix nicht pruefen.` }
      : { status: WARN, provider: null, detail: 'Kein vorgelagerter CDN-/DDoS-Schutz erkannt. Volumetrische Angriffe treffen den Server bzw. Anschluss direkt.' };
  } catch {
    return { status: NA, provider: null, detail: 'Website nicht erreichbar – vorgelagerter Schutz nicht pruefbar.' };
  }
}

/**
 * Lage ermitteln. deps: { fs, fetch, env, opnsense, processes, nginxDir }
 * -> { at, checks[], recommendations[], upstream, limitation, auto:false }
 */
async function assess(deps = {}) {
  const fs = deps.fs || fsDefault;
  const env = deps.env || process.env;
  const checks = [];
  const recs = [];
  const add = (id, status, value, detail) => checks.push({ id, status, value, detail });

  const sc = readNum(fs, '/proc/sys/net/ipv4/tcp_syncookies');
  const backlog = readNum(fs, '/proc/sys/net/ipv4/tcp_max_syn_backlog');
  const somax = readNum(fs, '/proc/sys/net/core/somaxconn');
  if (sc == null) add('syncookies', NA, null, 'tcp_syncookies nicht lesbar.');
  else {
    add('syncookies', sc >= 1 ? OK : WARN, sc, sc >= 1 ? `SYN-Cookies aktiv (${sc}); SYN-Backlog ${backlog ?? '–'}, somaxconn ${somax ?? '–'}.` : 'SYN-Cookies sind aus – SYN-Floods koennen die Verbindungstabelle fuellen.');
    if (sc < 1) recs.push({ id: 'enable-syncookies', title: 'SYN-Cookies aktivieren', how: 'sysctl -w net.ipv4.tcp_syncookies=1 (dauerhaft in /etc/sysctl.d/)', auto: false, websiteOfflineRisk: false });
  }

  let synRecv = null; const perIp = new Map();
  for (const [f, v6] of [['/proc/net/tcp', false], ['/proc/net/tcp6', true]]) {
    try { const r = parseTcp(fs.readFileSync(f, 'utf8'), v6); synRecv = (synRecv || 0) + r.synRecv; for (const [ip, n] of r.perIp) perIp.set(ip, (perIp.get(ip) || 0) + n); } catch { /* fehlt */ }
  }
  if (synRecv == null) add('synRecv', NA, null, '/proc/net/tcp nicht lesbar.');
  else add('synRecv', synRecv >= 2000 ? CRIT : synRecv >= 500 ? WARN : OK, synRecv, `${synRecv} halboffene Verbindungen (SYN_RECV).`);

  const ctCount = readNum(fs, '/proc/sys/net/netfilter/nf_conntrack_count');
  const ctMax = readNum(fs, '/proc/sys/net/netfilter/nf_conntrack_max');
  if (ctCount == null || !ctMax) add('conntrack', NA, null, 'Connection-Tracking nicht verfuegbar (Modul nicht geladen oder nicht lesbar).');
  else {
    const pct = Math.round((ctCount / ctMax) * 100);
    add('conntrack', pct >= 90 ? CRIT : pct >= 70 ? WARN : OK, pct, `Connection-Tracking ${ctCount}/${ctMax} (${pct} %).`);
    if (pct >= 70) recs.push({ id: 'conntrack-max', title: 'Connection-Tracking-Tabelle beobachten bzw. vergroessern', how: 'nf_conntrack_max pruefen; Ursache (Verbindungsflut einzelner Quellen) zuerst klaeren', auto: false, websiteOfflineRisk: false });
  }

  const top = [...perIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([ip, n]) => ({ ip, connections: n }));
  const limit = Number(env.DDOS_CONN_PER_IP_WARN) || 100;
  const heavy = top.filter((x) => x.connections >= limit);
  add('connPerIp', heavy.length ? WARN : OK, top, heavy.length ? `${heavy.length} Quelle(n) mit >= ${limit} gleichzeitigen Verbindungen.` : `Keine Quelle mit >= ${limit} gleichzeitigen Verbindungen.`);
  if (heavy.length) recs.push({ id: 'connection-limit', title: 'Verbindungen je IP begrenzen', how: 'nginx limit_conn bzw. nftables ct count; auffaellige Einzel-IP ueber „Entscheidungen“ zeitlich begrenzt sperren', targets: heavy.map((x) => x.ip), auto: false, websiteOfflineRisk: false });

  const procs = deps.processes || runningProcesses(fs);
  const proxy = ['nginx', 'apache2', 'httpd', 'caddy', 'haproxy', 'traefik'].find((p) => procs.has(p)) || null;
  if (!proxy) add('reverseProxy', NC, null, 'Kein Reverse-Proxy-Prozess gefunden (nginx, Apache, Caddy, HAProxy, Traefik).');
  else if (proxy === 'nginx') {
    const nl = nginxLimits(fs, deps.nginxDir);
    if (!nl.readable) add('reverseProxy', NA, 'nginx', 'nginx laeuft; Konfiguration nicht lesbar – Rate-Limits nicht pruefbar.');
    else {
      add('reverseProxy', nl.limitReq ? OK : WARN, 'nginx', `nginx laeuft; limit_req ${nl.limitReq ? 'gesetzt' : 'fehlt'}, limit_conn ${nl.limitConn ? 'gesetzt' : 'fehlt'}.`);
      if (!nl.limitReq) recs.push({ id: 'nginx-rate-limit', title: 'Rate-Limit in nginx einrichten', how: 'limit_req_zone $binary_remote_addr zone=req:10m rate=10r/s; limit_req zone=req burst=20 nodelay; – erst mit grosszuegigen Werten testen', auto: false, websiteOfflineRisk: true, note: 'Zu niedrige Werte koennen echte Besucher aussperren – nur nach Test und manuell.' });
    }
  } else add('reverseProxy', OK, proxy, `${proxy} laeuft (Rate-Limit-Pruefung nur fuer nginx umgesetzt).`);

  let opn;
  try { opn = (deps.opnsense || require('./opnsense')).isConfigured(); } catch { opn = false; }
  add('opnsense', opn ? OK : NC, opn, opn ? 'OPNsense-Anbindung konfiguriert (Regeln im Bereich Firewall).' : 'Keine OPNsense angebunden (optional).');

  const probe = env.AVAILABILITY_PROBE_URL || '';
  add('externalProbe', probe ? OK : NC, Boolean(probe), probe ? 'Externe Erreichbarkeitspruefung eingerichtet.' : 'Keine externe Erreichbarkeitspruefung (AVAILABILITY_PROBE_URL) – lokale Checks beweisen keine Erreichbarkeit von aussen.');
  if (!probe) recs.push({ id: 'external-probe', title: 'Externe Erreichbarkeitspruefung einrichten', how: 'AVAILABILITY_PROBE_URL auf einen Pruefdienst ausserhalb dieses Servers setzen', auto: false, websiteOfflineRisk: false });

  const upstream = await detectUpstream(env.AVAILABILITY_URL || env.SCAN_TARGET_URL || '', deps.fetch || fetch);
  add('upstream', upstream.status, upstream.provider, upstream.detail);
  if (upstream.status === WARN) recs.push({ id: 'upstream-ddos', title: 'Vorgelagerten DDoS-Schutz pruefen', how: 'Provider-DDoS-Schutz, CDN oder Scrubbing-Dienst vor die Website schalten (optional, kostenpflichtig je nach Anbieter)', auto: false, websiteOfflineRisk: false });

  return { at: new Date().toISOString(), checks, recommendations: recs, upstream, limitation: LIMITATION, auto: false };
}

module.exports = { assess, parseTcp, hexToIp, detectUpstream, nginxLimits, UPSTREAM, LIMITATION, STATUS: { OK, WARN, CRIT, NC, NA } };
