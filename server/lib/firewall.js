'use strict';

/**
 * firewall.js - liest den echten Firewall-Status des Hosts aus.
 * Unterstuetzt die Servnix-eigene nftables-Firewall (siehe scripts/servnix-firewall.sh),
 * ufw und rohes nftables/iptables als Fallback. Es wird NICHTS vorgetaeuscht:
 * wenn kein Regelwerk aktiv ist, wird das auch so gemeldet.
 *
 * Statuswerte:
 *   active: true   -> Regelwerk nachweislich geladen
 *   active: false  -> Regelwerk nachweislich NICHT geladen
 *   active: null   -> unbekannt (z. B. keine Berechtigung, Root erforderlich)
 */

const path = require('path');
const { run, commandExists } = require('./exec');
const firewallStatus = require('./firewallStatus');

const FW_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'servnix-firewall.sh');

function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

/**
 * Liest den Firewall-Status ueber das Script mit erhoehten Rechten aus, wenn
 * das Dashboard selbst nicht root ist (sonst kann nft nicht gelesen werden und
 * eine aktive Firewall wird faelschlich als "nicht vorhanden" gemeldet).
 * Setzt passwortloses sudo fuer das Firewall-Script voraus.
 */
async function servnixStateViaScript() {
  const res = isRoot()
    ? await run('bash', [FW_SCRIPT, 'fw-state'])
    : await run('sudo', ['-n', FW_SCRIPT, 'fw-state']);
  if (!res.ok) return null;
  const kv = {};
  for (const line of String(res.stdout).split('\n')) {
    const m = line.match(/^(\w+)=(.+)$/);
    if (m) kv[m[1]] = m[2].trim();
  }
  if (!kv.active) return null;
  if (kv.active !== 'yes') return { active: false, reason: 'Servnix-Firewall-Tabelle nicht geladen' };
  return {
    active: true,
    defaultDeny: kv.defaultDeny === 'yes',
    rateLimiting: kv.rateLimiting === 'yes',
    statefulFiltering: kv.stateful === 'yes',
    ruleCount: Number(kv.rules) || 0,
    via: 'sudo-script',
  };
}

/** Erkennt typische Berechtigungsfehler in stderr/error eines run()-Ergebnisses. */
function isPermissionError(res) {
  const text = `${res.stderr || ''} ${res.error || ''}`;
  return /permission denied|operation not permitted|you need to be root|must be run as root|not permitted|EACCES|EPERM/i.test(
    text
  );
}

async function getServnixNftStatus() {
  const hasNft = await commandExists('nft');
  if (!hasNft) return { active: false, reason: 'nft nicht installiert' };

  const res = await run('nft', ['list', 'table', 'inet', 'servnix_fw']);
  if (!res.ok) {
    if (isPermissionError(res)) {
      // Ohne Root kann nft nicht gelesen werden -> ueber das Script mit sudo
      // nachfragen, damit eine aktive Firewall nicht faelschlich als fehlend
      // gemeldet wird.
      const viaScript = await servnixStateViaScript();
      if (viaScript) return viaScript;
      return {
        active: null,
        permissionDenied: true,
        reason: 'Firewall-Status nicht pruefbar - passwortloses sudo fuer servnix-firewall.sh fehlt',
      };
    }
    return { active: false, reason: 'Servnix-Firewall-Tabelle "servnix_fw" nicht geladen' };
  }
  const rules = res.stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  const hasDropPolicy = /policy drop/.test(res.stdout);
  const hasRateLimit = /limit rate/.test(res.stdout);
  const hasEstablished = /ct state established, related accept|ct state established,related accept/.test(res.stdout);
  return {
    active: true,
    defaultDeny: hasDropPolicy,
    rateLimiting: hasRateLimit,
    statefulFiltering: hasEstablished,
    ruleCount: rules.length,
    raw: res.stdout,
  };
}

async function getUfwStatus() {
  const hasUfw = await commandExists('ufw');
  if (!hasUfw) return { available: false };
  const res = await run('ufw', ['status', 'verbose']);
  if (!res.ok) {
    if (isPermissionError(res)) {
      return {
        available: true,
        active: null,
        permissionDenied: true,
        error: 'Keine Berechtigung, ufw abzufragen (Root erforderlich)',
      };
    }
    return { available: true, active: null, error: res.error || res.stderr };
  }
  const active = /Status:\s*active/i.test(res.stdout);
  const rules = res.stdout
    .split('\n')
    .filter((l) => /ALLOW|DENY|REJECT|LIMIT/.test(l))
    .map((l) => l.trim());
  return { available: true, active, rules, raw: res.stdout };
}

/**
 * Zerlegt eine ss-Lokaladresse in Host und Port.
 * Beispiele: "0.0.0.0:22", "[::]:443", "*:80", "127.0.0.1:3306",
 *            "[::1]:631", "127.0.0.53%lo:53" (systemd-resolved)
 */
function parseLocalAddress(localAddr) {
  const match = localAddr.match(/^(.*):(\d+)$/);
  if (!match) return null;
  return { host: match[1], port: Number(match[2]) };
}

/** True, wenn die Adresse nur auf Loopback lauscht und damit von aussen nicht erreichbar ist. */
function isLoopbackAddress(host) {
  const h = host.replace(/^\[|\]$/g, '').split('%')[0];
  return h === '::1' || h === 'localhost' || /^127\./.test(h);
}

async function getOpenPorts() {
  // ss ist der moderne Nachfolger von netstat und auf praktisch jedem Linux vorhanden.
  const res = await run('ss', ['-tulnH']);
  if (!res.ok) {
    return { available: false, error: res.error };
  }
  const ports = res.stdout
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const cols = line.split(/\s+/);
      const proto = cols[0];
      const localAddr = cols[4] || '';
      const parsed = parseLocalAddress(localAddr);
      if (!parsed) return null;
      return {
        proto,
        address: localAddr,
        port: parsed.port,
        loopback: isLoopbackAddress(parsed.host),
      };
    })
    .filter(Boolean);

  const expected = new Set([22, 80, 443]);

  // Nur extern erreichbare Sockets zaehlen als "unerwartet"; Loopback wird separat ausgewiesen.
  const external = ports.filter((p) => !p.loopback);
  const loopbackOnly = ports.filter((p) => p.loopback);

  // Dedupe: derselbe Port auf 0.0.0.0 und [::] soll nur einmal gemeldet werden.
  const seen = new Set();
  const unexpected = external.filter((p) => {
    if (expected.has(p.port)) return false;
    const key = `${p.proto}:${p.port}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return {
    available: true,
    ports,
    external,
    loopbackOnly,
    unexpectedCount: unexpected.length,
    unexpected,
  };
}

async function getFail2banStatus() {
  const hasF2b = await commandExists('fail2ban-client');
  if (!hasF2b) return { available: false, reason: 'fail2ban-client nicht installiert' };
  const status = await run('fail2ban-client', ['status']);
  if (!status.ok) {
    if (isPermissionError(status)) {
      return {
        available: true,
        running: null,
        permissionDenied: true,
        error: 'Keine Berechtigung, fail2ban abzufragen (Root erforderlich)',
      };
    }
    return { available: true, running: false, error: status.stderr || status.error };
  }
  const jailsLine = status.stdout.split('\n').find((l) => l.includes('Jail list'));
  const jails = jailsLine
    ? jailsLine.split(':')[1].split(',').map((j) => j.trim()).filter(Boolean)
    : [];
  return { available: true, running: true, jails };
}

/** Prueft SYN-Flood-/DDoS-relevante Kernel-Parameter (sysctl). */
async function getDdosMitigationStatus() {
  const keys = [
    'net.ipv4.tcp_syncookies',
    'net.ipv4.tcp_max_syn_backlog',
    'net.ipv4.icmp_echo_ignore_broadcasts',
    'net.ipv4.conf.all.rp_filter',
    'net.ipv4.conf.all.accept_redirects',
    'net.ipv4.conf.all.send_redirects',
  ];
  const results = {};
  for (const key of keys) {
    const res = await run('sysctl', ['-n', key]);
    results[key] = res.ok ? res.stdout.trim() : null;
  }
  const synCookiesOn = results['net.ipv4.tcp_syncookies'] === '1';
  const rpFilterOn = results['net.ipv4.conf.all.rp_filter'] === '1' || results['net.ipv4.conf.all.rp_filter'] === '2';
  const redirectsOff = results['net.ipv4.conf.all.accept_redirects'] === '0';
  return { params: results, synCookiesOn, rpFilterOn, redirectsOff };
}

// --- Reichhaltiges Port-Inventar: Prozess, PID, User, systemd-Unit, Container ---

const fs = require('fs');

/** uid -> Benutzername aus /etc/passwd (einmalig gelesen). */
function uidNameMap() {
  try {
    const map = new Map();
    for (const line of fs.readFileSync('/etc/passwd', 'utf8').split('\n')) {
      const c = line.split(':');
      if (c.length >= 3) map.set(Number(c[2]), c[0]);
    }
    return map;
  } catch { return new Map(); }
}

/** Benutzer eines Prozesses ueber /proc/<pid>/status (Real-UID). */
function userOfPid(pid, uidMap) {
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const m = status.match(/^Uid:\s*(\d+)/m);
    if (!m) return null;
    const uid = Number(m[1]);
    return uidMap.get(uid) || String(uid);
  } catch { return null; }
}

/** systemd-Unit und Container eines Prozesses ueber /proc/<pid>/cgroup. */
function unitAndContainer(pid) {
  try {
    const cg = fs.readFileSync(`/proc/${pid}/cgroup`, 'utf8');
    let unit = null, container = null, cgroup = cg.trim();
    const unitM = cg.match(/([a-zA-Z0-9_.@-]+\.(?:service|scope))/);
    if (unitM) unit = unitM[1];
    const dockerM = cg.match(/(?:docker[/-]|libpod-)([0-9a-f]{12,64})/i);
    if (dockerM) { container = dockerM[1].slice(0, 12); unit = null; }
    else if (/kubepods/i.test(cg)) container = 'k8s';
    return { unit, container, cgroup };
  } catch { return { unit: null, container: null, cgroup: null }; }
}

/**
 * Reichhaltiges Inventar aller lauschenden TCP/UDP-Sockets (IPv4 + IPv6).
 * Nutzt `ss -tulnpH`; Prozessnamen erfordern Root. Liefert Rohdaten fuer
 * portClassify (keine Klassifizierung hier – nur Erhebung echter Fakten).
 */
async function getPortInventory() {
  const res = await run('ss', ['-tulnpH']);
  if (!res.ok) return { available: false, error: res.error || res.stderr };
  const uidMap = uidNameMap();
  const rows = [];
  for (const raw of res.stdout.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    const proto = (cols[0] || '').replace(/[0-9]/g, ''); // tcp/udp (tcp6 -> tcp)
    const localAddr = cols[4] || '';
    const parsed = parseLocalAddress(localAddr);
    if (!parsed) continue;
    // Prozessfeld: users:(("name",pid=123,fd=4),...)
    const procField = line.match(/users:\(\((.+)\)\)\s*$/);
    let process = null, pid = null, user = null, unit = null, container = null, cgroup = null;
    if (procField) {
      const first = procField[1].match(/"([^"]+)",pid=(\d+)/);
      if (first) {
        process = first[1];
        pid = Number(first[2]);
        user = userOfPid(pid, uidMap);
        const uc = unitAndContainer(pid);
        unit = uc.unit; container = uc.container; cgroup = uc.cgroup;
      }
    }
    rows.push({
      proto: proto === 'tcp' || proto === 'udp' ? proto : (proto || 'tcp'),
      host: parsed.host,
      port: parsed.port,
      process, pid, user, unit, container, cgroup,
    });
  }
  return { available: true, ports: rows, scannedAt: new Date().toISOString(), privileged: isRoot() };
}

async function scanFirewall() {
  const [servnix, ufw, ports, fail2ban, ddos] = await Promise.all([
    getServnixNftStatus(),
    getUfwStatus(),
    getOpenPorts(),
    getFail2banStatus(),
    getDdosMitigationStatus(),
  ]);
  const permissionDenied = Boolean(
    servnix.permissionDenied || ufw.permissionDenied || fail2ban.permissionDenied
  );
  const local = { servnix, ufw, ports, fail2ban, ddos, permissionDenied };
  // Das Dashboard laeuft absichtlich ohne Root/ohne sudo. Wenn der Root-Agent
  // einen frischen Snapshot veroeffentlicht hat, wird die unprivilegierte
  // Messung damit vervollstaendigt. Ein alter oder manipuliert wirkender
  // Snapshot wird ignoriert; dann bleibt der Zustand ehrlich unbekannt.
  // Laeuft der Dashboard-Prozess selbst als Root, misst er direkt und braucht
  // den Agenten-Snapshot nicht (diese Prozess-Entscheidung gehoert in den
  // Aufrufer, damit mergeAgentSnapshot eine reine, testbare Funktion bleibt).
  if (isRoot()) return local;
  return mergeAgentSnapshot(local, firewallStatus.readFresh());
}

function mergeAgentSnapshot(local, agentSnapshot) {
  if (!agentSnapshot || !agentSnapshot.source) return local;
  const out = { ...local };
  for (const key of ['servnix', 'ufw', 'fail2ban', 'ddos']) {
    const remote = agentSnapshot[key];
    if (remote && typeof remote === 'object' && Object.keys(remote).length) {
      out[key] = { ...(out[key] || {}), ...remote, via: 'agent-status' };
    }
  }
  // Falls das direkte ss nicht verfuegbar ist, darf der Agenten-Snapshot das
  // Port-Inventar liefern. Ein nicht-privilegiertes lokales Inventar bleibt
  // ansonsten vorrangig, weil es neuer sein kann.
  if ((!out.ports || out.ports.available !== true) && agentSnapshot.ports && agentSnapshot.ports.available) {
    out.ports = { ...agentSnapshot.ports, via: 'agent-status' };
  }
  out.permissionDenied = false;
  out.firewallStatusSource = 'servnix-agent';
  out.firewallStatusAgeSeconds = agentSnapshot.ageSeconds;
  return out;
}

module.exports = {
  scanFirewall,
  getPortInventory,
  getServnixNftStatus,
  getUfwStatus,
  getOpenPorts,
  getFail2banStatus,
  getDdosMitigationStatus,
  isPermissionError,
  isLoopbackAddress,
  mergeAgentSnapshot,
};
