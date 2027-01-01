'use strict';
/**
 * fw/detect.js – erkennt, welche Dienste auf dem Server tatsaechlich erreichbar sind.
 *
 * Nur lesend. Quellen (jede einzeln optional, Ausfall wird gemeldet statt geraten):
 *   - /proc/net/{tcp,tcp6,udp,udp6}   lauschende TCP-Sockets und ungebundene UDP-Sockets
 *   - /proc/<pid>/fd                   Socket -> Prozess (vollstaendig nur als root)
 *   - docker-proxy-Prozesse            veroeffentlichte Docker-Ports (Kommandozeile)
 *   - `docker ps`                      Container, Ports, Compose-Projekt (Mailcow)
 *   - `systemctl list-units`           laufende systemd-Dienste
 *   - `wg show all listen-port`, /etc/wireguard/*.conf, /sys/class/net/<if>/uevent
 *   - /opt/mailcow-dockerized          Mailcow-Installation
 *
 * Alle Zugriffe laufen ueber `deps`, damit Tests feste Beispieldaten einspeisen.
 */

const fsNode = require('fs');
const pathNode = require('path');

function defaultDeps() {
  return {
    readFile: (p) => { try { return fsNode.readFileSync(p, 'utf8'); } catch { return null; } },
    readdir: (p) => { try { return fsNode.readdirSync(p); } catch { return []; } },
    readlink: (p) => { try { return fsNode.readlinkSync(p); } catch { return null; } },
    exists: (p) => { try { fsNode.accessSync(p); return true; } catch { return false; } },
    run: (cmd, args, opts) => require('../exec').run(cmd, args, opts),
    getuid: () => (typeof process.getuid === 'function' ? process.getuid() : -1),
    env: process.env,
    now: () => new Date(),
  };
}

/* ------------------------------------------------------------ /proc/net */

function hexToIPv4(hex) {
  const n = parseInt(hex, 16);
  return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255].join('.');
}

function hexToIPv6(hex) {
  const words = [];
  for (let i = 0; i < 4; i++) {
    const w = hex.slice(i * 8, i * 8 + 8);
    // jedes 32-Bit-Wort liegt in Host-Byte-Reihenfolge (little endian)
    words.push(w.slice(6, 8) + w.slice(4, 6) + w.slice(2, 4) + w.slice(0, 2));
  }
  const groups = words.join('').match(/.{4}/g).map((g) => g.replace(/^0+(?=.)/, '').toLowerCase());
  const full = groups.join(':');
  if (full.startsWith('0:0:0:0:0:ffff:')) {
    const a = words[3];
    return `::ffff:${[0, 2, 4, 6].map((i) => parseInt(a.slice(i, i + 2), 16)).join('.')}`;
  }
  // laengste Nullfolge kuerzen
  let best = [-1, 0]; let cur = [-1, 0];
  groups.forEach((g, i) => {
    if (g === '0') { if (cur[0] < 0) cur = [i, 1]; else cur[1]++; if (cur[1] > best[1]) best = [...cur]; } else cur = [-1, 0];
  });
  if (best[1] < 2) return full;
  const left = groups.slice(0, best[0]).join(':');
  const right = groups.slice(best[0] + best[1]).join(':');
  return `${left}::${right}`;
}

/**
 * Parst eine /proc/net/{tcp,udp}[6]-Datei.
 * TCP: nur LISTEN (0A). UDP: nur ungebundene Sockets ohne Gegenstelle (Server-Sockets).
 */
function parseProcNet(text, proto, family) {
  if (!text) return [];
  const out = [];
  for (const line of text.split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10) continue;
    const [laddr, lport] = f[1].split(':');
    const [raddr, rport] = f[2].split(':');
    const state = f[3];
    const port = parseInt(lport, 16);
    if (!port) continue;
    if (proto === 'tcp' && state !== '0A') continue;
    if (proto === 'udp' && (parseInt(rport, 16) !== 0 || /[1-9a-f]/i.test(raddr))) continue;
    out.push({
      proto, family, port,
      address: family === 4 ? hexToIPv4(laddr) : hexToIPv6(laddr),
      uid: Number(f[7]), inode: Number(f[9]),
    });
  }
  return out;
}

/* ------------------------------------------------------------ Prozesse */

/** inode -> { pid, comm }, dazu alle Kommandozeilen (fuer docker-proxy). */
function scanProcesses(deps) {
  const byInode = new Map();
  const cmdlines = [];
  let pids = 0; let readable = 0;
  for (const name of deps.readdir('/proc')) {
    if (!/^\d+$/.test(name)) continue;
    pids++;
    const comm = (deps.readFile(`/proc/${name}/comm`) || '').trim();
    const cmd = (deps.readFile(`/proc/${name}/cmdline`) || '').split('\0').filter(Boolean);
    if (cmd.length) cmdlines.push({ pid: Number(name), comm, argv: cmd });
    const fds = deps.readdir(`/proc/${name}/fd`);
    if (fds.length) readable++;
    for (const fd of fds) {
      const l = deps.readlink(`/proc/${name}/fd/${fd}`);
      const m = l && l.match(/^socket:\[(\d+)\]$/);
      if (m && !byInode.has(Number(m[1]))) byInode.set(Number(m[1]), { pid: Number(name), comm });
    }
  }
  // Als root sind alle Prozesse lesbar; ohne root nur die eigenen.
  return { byInode, cmdlines, complete: deps.getuid() === 0 || (pids > 0 && readable >= pids * 0.9) };
}

/** docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 25 -container-ip 172.22.1.253 -container-port 25 */
function parseDockerProxy(argv) {
  if (!argv.length || !/docker-proxy$/.test(argv[0])) return null;
  const get = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : null; };
  const proto = get('-proto'); const hostPort = Number(get('-host-port'));
  if ((proto !== 'tcp' && proto !== 'udp') || !hostPort) return null;
  return { proto, hostIp: get('-host-ip') || '0.0.0.0', hostPort, containerIp: get('-container-ip'), containerPort: Number(get('-container-port')) || null };
}

/* ------------------------------------------------------------ Docker */

/** "0.0.0.0:25->25/tcp, [::]:25->25/tcp, 0.0.0.0:10000-10002->10000-10002/udp" */
function parseDockerPorts(s) {
  const out = [];
  for (const part of String(s || '').split(',').map((x) => x.trim()).filter(Boolean)) {
    const m = part.match(/^(?:(\[[0-9a-fA-F:]*\]|[0-9.]+|::):)?(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?\/(tcp|udp)$/);
    if (!m) continue; // nur intern (kein Host-Port) oder unbekanntes Format
    const hostIp = (m[1] || '0.0.0.0').replace(/^\[|\]$/g, '') || '::';
    const a = Number(m[2]); const b = m[3] ? Number(m[3]) : a;
    const c = Number(m[4]);
    if (b - a > 1000) continue; // unplausibel grosse Bereiche nicht aufblasen
    for (let p = a; p <= b; p++) out.push({ proto: m[6], hostIp, hostPort: p, containerPort: c + (p - a) });
  }
  return out;
}

function parseLabels(s) {
  const o = {};
  for (const kv of String(s || '').split(',')) { const i = kv.indexOf('='); if (i > 0) o[kv.slice(0, i)] = kv.slice(i + 1); }
  return o;
}

async function dockerContainers(deps) {
  let r;
  try { r = await deps.run('docker', ['ps', '--no-trunc', '--format', '{{json .}}'], { timeout: 8000 }); } catch (e) { return { available: false, reason: e.message, containers: [] }; }
  if (!r || !r.ok) return { available: false, reason: ((r && (r.stderr || r.error)) || 'docker nicht verfuegbar').toString().trim().slice(0, 200), containers: [] };
  const containers = [];
  for (const line of String(r.stdout || '').split('\n').filter(Boolean)) {
    let j; try { j = JSON.parse(line); } catch { continue; }
    const labels = parseLabels(j.Labels);
    containers.push({
      name: String(j.Names || '').slice(0, 120), image: String(j.Image || '').slice(0, 160),
      project: labels['com.docker.compose.project'] || null, service: labels['com.docker.compose.service'] || null,
      networks: String(j.Networks || '').split(',').filter(Boolean), ports: parseDockerPorts(j.Ports),
    });
  }
  return { available: true, containers };
}

/* ------------------------------------------------------------ systemd */

async function systemdUnits(deps) {
  let r;
  try { r = await deps.run('systemctl', ['list-units', '--type=service', '--state=running', '--no-legend', '--plain', '--no-pager'], { timeout: 8000 }); } catch { r = null; }
  if (!r || !r.ok) return { available: false, units: [] };
  const units = String(r.stdout || '').split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((u) => u && u.endsWith('.service'));
  return { available: true, units };
}

/* ------------------------------------------------------------ WireGuard */

async function wireguard(deps) {
  const out = new Map();
  let r = null;
  try { r = await deps.run('wg', ['show', 'all', 'listen-port'], { timeout: 5000 }); } catch { r = null; }
  if (r && r.ok) {
    for (const l of String(r.stdout || '').split('\n')) {
      const m = l.trim().match(/^(\S+)\s+(\d+)$/);
      if (m && Number(m[2])) out.set(m[1], { iface: m[1], port: Number(m[2]), source: 'wg' });
    }
  }
  for (const f of deps.readdir('/etc/wireguard')) {
    if (!f.endsWith('.conf')) continue;
    const iface = f.slice(0, -5);
    if (out.has(iface)) continue;
    const m = (deps.readFile(`/etc/wireguard/${f}`) || '').match(/^\s*ListenPort\s*=\s*(\d+)/mi);
    if (m) out.set(iface, { iface, port: Number(m[1]), source: 'config' });
  }
  const ifaces = [];
  for (const i of deps.readdir('/sys/class/net')) if (/DEVTYPE=wireguard/.test(deps.readFile(`/sys/class/net/${i}/uevent`) || '')) ifaces.push(i);
  for (const i of ifaces) if (!out.has(i)) out.set(i, { iface: i, port: null, source: 'interface' });
  return [...out.values()];
}

/* ------------------------------------------------------------ Hauptfunktion */

async function detect(overrides = {}) {
  const deps = { ...defaultDeps(), ...overrides };
  const env = deps.env || {};
  const sockets = [
    ...parseProcNet(deps.readFile('/proc/net/tcp'), 'tcp', 4), ...parseProcNet(deps.readFile('/proc/net/tcp6'), 'tcp', 6),
    ...parseProcNet(deps.readFile('/proc/net/udp'), 'udp', 4), ...parseProcNet(deps.readFile('/proc/net/udp6'), 'udp', 6),
  ];
  const procAvailable = deps.readFile('/proc/net/tcp') != null;
  const procs = scanProcesses(deps);
  for (const s of sockets) {
    s.kernel = s.inode === 0;
    s.process = s.inode ? procs.byInode.get(s.inode) || null : null;
  }
  const proxies = procs.cmdlines.map((c) => { const p = parseDockerProxy(c.argv); return p ? { ...p, pid: c.pid } : null; }).filter(Boolean);
  const [docker, systemd, wg] = await Promise.all([dockerContainers(deps), systemdUnits(deps), wireguard(deps)]);

  const range = (deps.readFile('/proc/sys/net/ipv4/ip_local_port_range') || '32768 60999').trim().split(/\s+/).map(Number);
  const mailcowDir = ['/opt/mailcow-dockerized/mailcow.conf', '/opt/mailcow/mailcow.conf'].find((p) => deps.exists(p)) || null;
  const mailcowContainers = docker.containers.filter((c) => /mailcow/i.test(c.project || '') || /mailcow/i.test(c.name));
  const sshPorts = [...new Set(sockets.filter((s) => s.proto === 'tcp' && s.process && s.process.comm === 'sshd').map((s) => s.port))];

  return {
    collectedAt: deps.now().toISOString(),
    root: deps.getuid() === 0,
    sources: {
      proc: procAvailable ? 'ok' : 'unavailable',
      processes: procs.complete ? 'ok' : 'partial',
      docker: docker.available ? 'ok' : 'unavailable',
      systemd: systemd.available ? 'ok' : 'unavailable',
    },
    sockets,
    docker: { available: docker.available, reason: docker.reason || null, containers: docker.containers, proxies },
    systemd,
    wireguard: wg,
    mailcow: { detected: !!(mailcowDir || mailcowContainers.length), dir: mailcowDir ? pathNode.dirname(mailcowDir) : null, containers: mailcowContainers.length },
    sshPorts,
    dashboard: {
      port: Number(env.DASHBOARD_PORT || env.PORT || 3000) || 3000,
      bind: env.DASHBOARD_BIND_ADDRESS || env.HOST || '127.0.0.1',
    },
    ephemeralRange: range.length === 2 && range.every(Number.isInteger) ? range : [32768, 60999],
  };
}

module.exports = { detect, parseProcNet, hexToIPv4, hexToIPv6, parseDockerPorts, parseDockerProxy, parseLabels, scanProcesses };
