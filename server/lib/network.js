'use strict';

/**
 * network.js - Live-Netzwerk-Monitoring aus ECHTEN Systemquellen.
 *
 * - Durchsatz je Interface aus /proc/net/dev (Delta zwischen zwei Abfragen).
 * - Verbindungen nach Status + Top-Talker aus `ss -tan` / established.
 * - Disk-Belegung aus `df`, Swap aus /proc/meminfo.
 *
 * Passt zur Servnix-Philosophie: keine Demo-/Beispieldaten. Fehlt eine Quelle
 * (z. B. kein /proc, kein `ss`), wird das jeweilige Feld als "nicht verfuegbar"
 * geliefert statt geschaetzt.
 *
 * Wird im /api/live-SSE-Stream einmal pro Tick aufgerufen (siehe index.js).
 * Der Durchsatz ist delta-basiert: der erste Tick liefert 0, ab dem zweiten
 * echte Bytes/Sekunde.
 */

const fs = require('fs');
const { run } = require('./exec');

// Virtuelle / lokale Interfaces beim Durchsatz ignorieren.
const IFACE_IGNORE = /^(lo|docker|br-|veth|virbr|tap|tun|wg|cni|flannel|cali|ifb|dummy)/;

let lastSample = null; // { ts, perIface: { name: { rx, tx } } }

/* ---------- Durchsatz ---------- */

function readProcNetDev() {
  let raw;
  try {
    raw = fs.readFileSync('/proc/net/dev', 'utf8');
  } catch {
    return null; // z. B. Nicht-Linux oder eingeschraenkter Container
  }
  const perIface = {};
  for (const line of raw.split('\n')) {
    const m = /^\s*([^:]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    const name = m[1].trim();
    if (IFACE_IGNORE.test(name)) continue;
    const cols = m[2].trim().split(/\s+/).map(Number);
    // Spaltenreihenfolge in /proc/net/dev: rx bytes=[0], tx bytes=[8]
    perIface[name] = { rx: cols[0] || 0, tx: cols[8] || 0 };
  }
  return perIface;
}

/**
 * Durchsatz seit dem letzten Aufruf. rxBps/txBps sind Bytes pro Sekunde,
 * summiert ueber alle physischen Interfaces.
 */
function throughput() {
  const now = Date.now();
  const perIface = readProcNetDev();
  if (!perIface) return { available: false, ifaces: [], rxBps: 0, txBps: 0 };

  let rxBps = 0;
  let txBps = 0;
  const ifaces = [];
  if (lastSample) {
    const dt = (now - lastSample.ts) / 1000;
    if (dt > 0) {
      for (const [name, cur] of Object.entries(perIface)) {
        const prev = lastSample.perIface[name];
        if (!prev) continue;
        // max(0, ...) faengt Counter-Resets (Interface neu, Reboot) ab.
        const rx = Math.max(0, cur.rx - prev.rx) / dt;
        const tx = Math.max(0, cur.tx - prev.tx) / dt;
        rxBps += rx;
        txBps += tx;
        ifaces.push({ name, rxBps: Math.round(rx), txBps: Math.round(tx) });
      }
    }
  }
  lastSample = { ts: now, perIface };
  ifaces.sort((a, b) => b.rxBps + b.txBps - (a.rxBps + a.txBps));
  return { available: true, ifaces, rxBps: Math.round(rxBps), txBps: Math.round(txBps) };
}

/* ---------- Verbindungen / Top-Talker ---------- */

function splitAddr(addr) {
  if (!addr) return { ip: null, port: null };
  const m6 = /^\[(.+)\]:(\d+|\*)$/.exec(addr); // [::1]:22
  if (m6) return { ip: m6[1], port: m6[2] === '*' ? null : Number(m6[2]) };
  const i = addr.lastIndexOf(':');
  if (i < 0) return { ip: addr, port: null };
  const ip = addr.slice(0, i);
  const port = addr.slice(i + 1);
  return { ip: ip === '*' ? null : ip, port: port === '*' ? null : Number(port) };
}

function isLoopback(ip) {
  return ip === '::1' || ip === '0.0.0.0' || (typeof ip === 'string' && ip.startsWith('127.'));
}

/**
 * Verbindungen nach Status zaehlen und Top-Talker (ESTABLISHED) ermitteln.
 * Nutzt `ss -tan` (TCP, alle States, numerisch).
 */
async function connections() {
  const res = await run('ss', ['-tan']);
  if (!res.ok) return { available: false, states: {}, talkers: [], total: 0 };

  const states = {};
  const talkerMap = {};
  const lines = res.stdout.split('\n').slice(1).filter(Boolean); // Kopfzeile weg
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const state = parts[0];
    states[state] = (states[state] || 0) + 1;
    if (state === 'ESTAB') {
      const peer = splitAddr(parts[4]);
      const local = splitAddr(parts[3]);
      if (peer.ip && !isLoopback(peer.ip)) {
        const t = talkerMap[peer.ip] || (talkerMap[peer.ip] = { ip: peer.ip, count: 0, ports: new Set() });
        t.count++;
        if (local.port) t.ports.add(local.port);
      }
    }
  }
  const talkers = Object.values(talkerMap)
    .map((t) => ({ ip: t.ip, count: t.count, ports: [...t.ports].sort((a, b) => a - b).slice(0, 4) }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);

  return {
    available: true,
    states: {
      established: states.ESTAB || 0,
      timeWait: states['TIME-WAIT'] || 0,
      synRecv: states['SYN-RECV'] || 0,
      listen: states.LISTEN || 0,
      closeWait: states['CLOSE-WAIT'] || 0,
    },
    total: lines.length,
    talkers,
  };
}

/* ---------- Disk / Swap ---------- */

async function diskSwap() {
  const out = { diskPct: null, diskUsedGB: null, diskTotalGB: null, swapPct: null };

  const df = await run('df', ['-BG', '--output=pcent,used,size', '/']);
  if (df.ok) {
    const last = df.stdout.trim().split('\n').pop().trim();
    const m = /(\d+)%\s+(\d+)G\s+(\d+)G/.exec(last);
    if (m) {
      out.diskPct = Number(m[1]);
      out.diskUsedGB = Number(m[2]);
      out.diskTotalGB = Number(m[3]);
    }
  }

  try {
    const mem = fs.readFileSync('/proc/meminfo', 'utf8');
    const total = /SwapTotal:\s+(\d+)/.exec(mem);
    const free = /SwapFree:\s+(\d+)/.exec(mem);
    if (total && free) {
      const t = Number(total[1]);
      out.swapPct = t > 0 ? Math.round((1 - Number(free[1]) / t) * 100) : 0;
    }
  } catch {
    /* /proc/meminfo nicht lesbar -> swapPct bleibt null (= n/a im Dashboard) */
  }
  return out;
}

/* ---------- Gesamt-Snapshot fuer den Live-Stream ---------- */

async function sample() {
  const tp = throughput();
  const [conn, ds] = await Promise.all([connections(), diskSwap()]);
  return { ts: Date.now(), throughput: tp, connections: conn, disk: ds };
}

module.exports = { sample, throughput, connections, diskSwap, splitAddr };
