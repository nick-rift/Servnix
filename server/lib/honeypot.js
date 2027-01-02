'use strict';

/**
 * honeypot.js - "Servnix Honeypot": eine Fake-Admin-Login-Seite als Koeder.
 *
 * Laeuft auf einem eigenen, oeffentlich erreichbaren Port (HONEYPOT_PORT).
 * Legitime Nutzer haben dort nichts zu suchen - deshalb gilt JEDE Interaktion
 * (ein Login-Versuch oder das Abklappern verdaechtiger Pfade) als Angriff:
 * die Quell-IP wird SOFORT und dauerhaft gesperrt (App-Blockliste + nftables-
 * Blackhole + Security-Event), genau wie bei SSH-Bruteforce.
 *
 * Wichtig: Der Koeder gibt sich als generische "Server-Administration" aus -
 * er imitiert KEINE echte Firma/Marke und sammelt keine echten Opfer-Daten.
 * Es ist eine reine Verteidigungsfalle auf dem EIGENEN Server.
 *
 * Ueber das Dashboard ein-/ausschaltbar (enable/disable).
 */

const http = require('http');
const os = require('os');
const fs = require('fs');
const path = require('path');
const blocklist = require('./blocklist');
const publicIp = require('./publicIp');

// Zustandsdatei, damit das Dashboard (eigener Prozess) den im Agent laufenden
// Honeypot korrekt als aktiv anzeigt - sonst stuenden beide Prozesse blind.
const STATE_DIR = require('./dataDir').resolveDataDir();
const HP_STATE_FILE = path.join(STATE_DIR, 'honeypot-state.json');
function persistState(s) {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(HP_STATE_FILE, JSON.stringify({ enabled: s.enabled, port: s.port, caught: s.caught, lastCatch: s.lastCatch, recent: s.recent, at: new Date().toISOString() }));
  } catch { /* best effort */ }
}
function readState() {
  try {
    const s = JSON.parse(fs.readFileSync(HP_STATE_FILE, 'utf8'));
    // frisch genug? (Agent schreibt bei jeder Aenderung; 2 min Toleranz)
    if (s && s.at && Date.now() - Date.parse(s.at) < 120000) return s;
    return s && s.enabled ? s : null; // bei "enabled" auch aelteren Stand zeigen
  } catch { return null; }
}

/** Nicht-interne IPv4-Adressen des Servers (worueber der Koeder erreichbar ist). */
function serverAddresses() {
  const out = [];
  // Das Auslesen der Interfaces kann in eingeschraenkten Containern oder
  // Namespaces mit einem nativen Systemfehler abbrechen. Die Anzeige des
  // Honeypots darf dadurch niemals den gesamten Dashboard-Prozess beenden.
  let ifaces;
  try {
    ifaces = os.networkInterfaces();
  } catch {
    return out;
  }
  for (const [name, addrs] of Object.entries(ifaces)) {
    for (const a of addrs || []) {
      if (a.family === 'IPv4' && !a.internal) out.push({ iface: name, address: a.address });
    }
  }
  return out;
}

let server = null;
let listening = false;
let currentPort = 0;
const stats = { caught: 0, lastCatch: null, recent: [] };

function envPort() {
  const p = Number(process.env.HONEYPOT_PORT);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 2222;
}

/** Generische (markenfreie) Fake-Admin-Login-Seite. */
function lurePage() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Server Administration — Login</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0d1117;color:#c9d1d9;font-family:-apple-system,Segoe UI,Roboto,sans-serif}
.box{width:340px;padding:34px;background:#161b22;border:1px solid #30363d;border-radius:10px;box-shadow:0 10px 40px rgba(0,0,0,.5)}
h1{font-size:18px;margin:0 0 4px;text-align:center}
.sub{font-size:12px;color:#8b949e;text-align:center;margin-bottom:22px}
label{font-size:12px;color:#8b949e;display:block;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:9px 11px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;font-size:14px}
button{width:100%;margin-top:20px;padding:10px;background:#238636;border:none;border-radius:6px;color:#fff;font-weight:600;font-size:14px;cursor:pointer}
.foot{margin-top:16px;font-size:11px;color:#6e7681;text-align:center}
</style></head><body>
<form class="box" method="POST" action="/login" autocomplete="off">
<h1>Server Administration</h1>
<div class="sub">Restricted area — authorized personnel only</div>
<label>Username</label><input name="username" autofocus>
<label>Password</label><input name="password" type="password">
<button type="submit">Sign in</button>
<div class="foot">v2.4.1 · internal management console</div>
</form></body></html>`;
}

function clientIp(req) {
  const raw = req.socket.remoteAddress || '';
  return blocklist.normalizeIp(raw);
}

/** Eine Interaktion ist alles ausser dem reinen Abruf der Login-Seite. */
function isAttack(req) {
  if (req.method !== 'GET') return true;
  const url = (req.url || '/').split('?')[0];
  return !(url === '/' || url === '/favicon.ico');
}

async function handle(req, res) {
  try {
    if (isAttack(req)) {
      const ip = clientIp(req);
      // Private/Loopback/Allowlist werden von blockIp selbst verschont.
      const result = await blocklist.blockIp(ip, `Honeypot ausgeloest (${req.method} ${(req.url || '').slice(0, 80)})`, 'honeypot');
      if (result.ok && !result.alreadyBlocked) {
        stats.caught++;
        stats.lastCatch = new Date().toISOString();
        stats.recent.unshift({ ip, at: stats.lastCatch, path: (req.url || '').slice(0, 80), method: req.method });
        stats.recent = stats.recent.slice(0, 20);
        persistState({ enabled: true, port: currentPort, caught: stats.caught, lastCatch: stats.lastCatch, recent: stats.recent });
      }
      // Dem Angreifer eine glaubwuerdige Fehlermeldung zeigen (Zeit verschwenden).
      res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!DOCTYPE html><title>403</title><body style="font-family:sans-serif;background:#0d1117;color:#c9d1d9;text-align:center;padding-top:80px"><h2>Access denied</h2><p>Invalid credentials.</p></body>');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Powered-By': 'PHP/7.4.3' });
    res.end(lurePage());
  } catch {
    res.writeHead(500);
    res.end();
  }
}

function enable(port = envPort()) {
  return new Promise((resolve) => {
    if (listening) return resolve({ ok: true, alreadyRunning: true, port: currentPort });
    server = http.createServer(handle);
    server.on('error', (err) => {
      listening = false;
      resolve({ ok: false, error: err.code === 'EADDRINUSE' ? `Port ${port} ist bereits belegt` : err.message });
    });
    // Bewusst 0.0.0.0: der Koeder MUSS von aussen erreichbar sein.
    server.listen(port, '0.0.0.0', () => {
      listening = true;
      currentPort = port;
      persistState({ enabled: true, port, caught: stats.caught, lastCatch: stats.lastCatch, recent: stats.recent });
      resolve({ ok: true, port });
    });
  });
}

function disable() {
  return new Promise((resolve) => {
    if (!server || !listening) {
      listening = false;
      persistState({ enabled: false, port: currentPort || envPort(), caught: stats.caught, lastCatch: stats.lastCatch, recent: stats.recent });
      return resolve({ ok: true });
    }
    server.close(() => {
      listening = false;
      server = null;
      persistState({ enabled: false, port: currentPort || envPort(), caught: stats.caught, lastCatch: stats.lastCatch, recent: stats.recent });
      resolve({ ok: true });
    });
  });
}

function getState() {
  // Laeuft der Honeypot in DIESEM Prozess (Agent)? Dann Live-Daten. Sonst
  // (Dashboard-Prozess) den vom Agent persistierten Zustand lesen, damit die
  // Anzeige nicht faelschlich "inaktiv" zeigt.
  const shared = listening ? null : readState();
  const enabled = listening ? true : Boolean(shared && shared.enabled);
  const port = listening ? currentPort : (shared && shared.port) || envPort();
  const caught = listening ? stats.caught : (shared && shared.caught) || 0;
  const lastCatch = listening ? stats.lastCatch : (shared && shared.lastCatch) || null;
  const recent = listening ? stats.recent : (shared && shared.recent) || [];
  const addresses = serverAddresses();
  const pub = publicIp.current();
  // Feste/oeffentliche IP zuerst (darueber erreichen Angreifer den Koeder),
  // danach die lokalen Interface-Adressen.
  const endpoints = [];
  if (pub) endpoints.push(`${pub}:${port}`);
  for (const a of addresses) endpoints.push(`${a.address}:${port}`);
  return {
    enabled,
    port,
    bindHost: '0.0.0.0',
    publicIp: pub,
    publicIpFixed: publicIp.isFixed(),
    addresses,
    endpoints,
    // Haupt-Adresse fuer die Anzeige: feste IP, sonst erste lokale.
    primaryEndpoint: endpoints[0] || null,
    caught,
    lastCatch,
    recent,
  };
}

module.exports = { enable, disable, getState, envPort, serverAddresses };
