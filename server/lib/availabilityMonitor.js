'use strict';

/**
 * availabilityMonitor.js – fuehrt die Verfuegbarkeits-Healthchecks mit ECHTEN
 * Systemdaten aus, aber NUR LESEND (Monitor-Modus). Keine Neustarts, keine
 * Firewall-Aenderungen, kein Lockdown, keine Secrets im Log.
 *
 * Komponiert availabilityChecks (reine Klassifizierer) mit realen Lesern:
 *   - HTTP: AVAILABILITY_URL (oder SCAN_TARGET_URL)
 *   - TLS:  server/lib/ssl.checkTlsConnection
 *   - systemd: konfigurierbare Units (AVAILABILITY_UNITS)
 *   - Ressourcen: /proc/loadavg, /proc/meminfo, df, ss
 *   - DB: leichter SELECT mit festem Timeout
 *   - externer Probe: AVAILABILITY_PROBE_URL (sonst "nicht eingerichtet")
 *   - Agent-Heartbeat: guardHeartbeat
 */

const fs = require('fs');
const os = require('os');
const ac = require('./availabilityChecks');
const { run, commandExists } = require('./exec');
const guardHeartbeat = require('./guardHeartbeat');

function envList(name, fallback = []) {
  const v = process.env[name];
  if (!v) return fallback;
  return v.split(',').map((s) => s.trim()).filter(Boolean);
}

// --- reale Leser --------------------------------------------------------

async function tlsImpl(host, port) {
  const ssl = require('./ssl');
  const r = await ssl.checkTlsConnection(host, port);
  return { valid: r.reachable && (r.authorized || r.daysRemaining > 0), daysLeft: r.daysRemaining };
}

// Fragt LoadState/ActiveState einer Unit ab und erkennt, ob systemctl ueberhaupt
// verfuegbar ist (Dev/Test ohne systemd -> UNAVAILABLE, nie faelschlich kritisch).
let _systemctlAvailable = null;
async function systemdProbe(unit) {
  if (_systemctlAvailable === null) {
    _systemctlAvailable = await commandExists('systemctl');
  }
  if (!_systemctlAvailable) return { available: false };
  const r = await run('systemctl', ['show', unit, '-p', 'LoadState', '-p', 'ActiveState', '--value']);
  if (r.permissionDenied || /permission|not permitted|access denied/i.test(r.stderr || r.error || '')) {
    return { available: true, permissionDenied: true };
  }
  if (!r.ok && !r.stdout) return { available: true, loadState: 'not-found' };
  // Ausgabe: zwei Zeilen (LoadState, ActiveState) im --value-Modus
  const lines = String(r.stdout || '').trim().split('\n').map((l) => l.trim());
  return { available: true, loadState: lines[0] || '', activeState: lines[1] || '' };
}

async function readResources() {
  // CPU: 1-Minuten-Load relativ zur Kernzahl (grobe Auslastung in %)
  const cores = os.cpus().length || 1;
  let cpuPct = null;
  try { cpuPct = Math.round((os.loadavg()[0] / cores) * 100); } catch { /* egal */ }
  // RAM
  let ramPct = null;
  try {
    const mi = fs.readFileSync('/proc/meminfo', 'utf8');
    const total = Number((mi.match(/MemTotal:\s+(\d+)/) || [])[1]);
    const avail = Number((mi.match(/MemAvailable:\s+(\d+)/) || [])[1]);
    if (total && avail) ramPct = Math.round((1 - avail / total) * 100);
  } catch { /* fallback os */ ramPct = Math.round((1 - os.freemem() / os.totalmem()) * 100); }
  // Disk (Root-FS)
  let diskPct = null;
  try {
    const df = await run('df', ['-P', '/']);
    const line = String(df.stdout || '').trim().split('\n').pop();
    const m = line && line.match(/(\d+)%/);
    if (m) diskPct = Number(m[1]);
  } catch { /* egal */ }
  // Verbindungen + SYN_RECV
  let connections = null, synRecv = null;
  try {
    const ss = await run('ss', ['-ant']);
    const lines = String(ss.stdout || '').split('\n');
    connections = Math.max(0, lines.length - 1);
    synRecv = lines.filter((l) => /SYN-RECV/.test(l)).length;
  } catch { /* egal */ }
  return { cpuPct, ramPct, diskPct, connections, synRecv };
}

function dbPing() {
  // leichter Read-Only-Ping; wirft bei Fehler.
  return (async () => {
    const db = require('./db');
    try { db.get().listActions(1); return { ok: true }; } catch (e) { return { ok: false, error: e.message }; }
  })();
}

// --- Gesamtlauf (Snapshot) ---------------------------------------------

async function snapshot() {
  const url = process.env.AVAILABILITY_URL || process.env.SCAN_TARGET_URL || '';
  const probe = process.env.AVAILABILITY_PROBE_URL || '';
  const units = envList('AVAILABILITY_UNITS', ['servnix-agent', 'servnix-dashboard']);
  let tlsHost = '';
  try { if (url) tlsHost = new URL(url).hostname; } catch { /* egal */ }

  const [httpLocal, tls, resources, database, external, ...systemd] = await Promise.all([
    ac.checkHttp(url, { source: 'local' }),
    tlsHost ? ac.checkTls(tlsHost, 443, { tlsImpl }) : Promise.resolve(ac.rec('tls', ac.STATUS.NOT_CONFIGURED, {})),
    ac.checkResources({ readImpl: readResources }),
    ac.checkDatabase({ pingImpl: dbPing }),
    ac.checkExternalProbe(probe),
    ...units.map((u) => ac.checkSystemd(u, { probeImpl: systemdProbe })),
  ]);

  const hb = guardHeartbeat.read();
  const agent = ac.classifyAgent({ lastHeartbeat: hb.at, intervalSec: hb.intervalSeconds || 30 });

  // Heartbeat-Kopplung: laeuft der Agent-Dienst zwar (active=OK), ist sein
  // Heartbeat aber veraltet, zeigen wir "Veraltet" statt faelschlich "OK".
  const agentUnit = process.env.AVAILABILITY_AGENT_UNIT || 'servnix-agent';
  for (const c of systemd) {
    if (c.name === 'systemd:' + agentUnit && c.status === ac.STATUS.OK && agent.status === ac.STATUS.STALE) {
      c.status = ac.STATUS.STALE;
      c.detail = { ...(c.detail || {}), heartbeat: 'veraltet' };
    }
  }

  const website = ac.aggregateWebsite({ local: httpLocal, external });
  const checks = [httpLocal, tls, resources, database, external, ...systemd];
  const overall = ac.worstStatus(checks.map((c) => c.status));

  return {
    monitorOnly: true,              // Hinweis: nur Beobachtung, keine Aktionen
    generatedAt: new Date().toISOString(),
    serverUp: true,                 // der Dashboard-Prozess antwortet
    agent: { status: agent.status, active: agent.active, ageSec: agent.ageSec, heartbeatAt: hb.at },
    website,                        // reachable: true|false|null (null = extern nicht eingerichtet)
    externalConfigured: !!probe,
    overall,
    checks,
  };
}

module.exports = { snapshot, readResources, tlsImpl, systemdProbe };
