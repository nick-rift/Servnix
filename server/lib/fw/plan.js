'use strict';
/**
 * fw/plan.js – vergleicht erkannte Dienste mit der geplanten Firewall.
 *
 *   buildPlan(config, detection, env)  -> was das Regelwerk erlauben wird
 *   check(detection, config, env)      -> { ok, blockers, warnings, endpoints, plan, proposal }
 *
 * Grundsatz: Ein Dienst, der heute von aussen (oder aus dem LAN) erreichbar ist, darf
 * durch das Einschalten der Firewall nicht unbemerkt wegfallen. Jeder solche Fall ist ein
 * Blocker: Die Firewall wird dann nicht aktiviert. Aufgeloest wird ein Blocker nur durch
 * eine ausdrueckliche Regel (Port, Dienst, internes Netz) oder durch die ausdrueckliche
 * Entscheidung "bewusst nicht erreichbar" (acknowledged) – beides nur mit Freigabe.
 */

const net = require('net');
const crypto = require('crypto');
const catalog = require('./catalog');
const fwConfig = require('./config');

/* ------------------------------------------------------------ Adressen */

function ipToBig(ip) {
  const v = String(ip).replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  if (net.isIPv4(v)) return { fam: 4, n: v.split('.').reduce((a, o) => (a << 8n) + BigInt(Number(o)), 0n) };
  if (!net.isIPv6(v)) return null;
  let [head, tail] = v.split('::');
  const h = head ? head.split(':') : [];
  const t = tail != null ? (tail ? tail.split(':') : []) : null;
  const groups = t == null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return { fam: 6, n: groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g || '0', 16)), 0n) };
}

function inCidr(ip, cidr) {
  const a = ipToBig(ip);
  const [base, pfx] = cidr.split('/');
  const b = ipToBig(base);
  if (!a || !b || a.fam !== b.fam) return false;
  const bits = a.fam === 4 ? 32 : 128;
  const p = BigInt(Number(pfx));
  const shift = BigInt(bits) - p;
  return (a.n >> shift) === (b.n >> shift);
}

function exposureOf(address) {
  const a = String(address || '').replace(/^\[|\]$/g, '').split('%')[0];
  if (a === '0.0.0.0' || a === '::' || a === '*' || a === '') return 'public';
  if (/^127\./.test(a) || a === '::1' || a === '::ffff:127.0.0.1') return 'loopback';
  if (require('../sentinel/eventModel').isPrivateIp(a)) return 'lan';
  return 'public';
}

const RANK = { loopback: 0, lan: 1, public: 2 };

/* ------------------------------------------------------------ Plan */

function sshPortsOf(config, detection, env) {
  const fromEnv = [env.SERVNIX_SSH_PORT, env.GUARD_SSH_PORT, env.SSH_PORT].map(Number).filter(fwConfig.isPort);
  return [...new Set([22, ...fromEnv, ...(config.sshPorts || []), ...((detection && detection.sshPorts) || [])])].sort((a, b) => a - b);
}

function activePublicPorts(detection) {
  const out = { tcp: new Set(), udp: new Set() };
  if (!detection) return out;
  for (const e of endpoints(detection).list) {
    if (e.exposure === 'public') out[e.proto].add(e.port);
  }
  return out;
}

function buildPlan(config, detection, env = process.env, { allowlist = [], configSource = null } = {}) {
  const ssh = sshPortsOf(config, detection, env);
  const dash = detection ? detection.dashboard : { port: Number(env.PORT || 3000), bind: env.DASHBOARD_BIND_ADDRESS || env.HOST || '127.0.0.1' };
  const dashPublic = exposureOf(dash.bind) === 'public';
  const named = (config.services || []).map((s) => catalog.NAMED_SERVICES[s]);
  // allowed-tcp-ports stammt aus einer alten, pauschalen Portliste. Sie darf nur
  // Ports weiterreichen, die aktuell wirklich oeffentlich lauschen; eine neue
  // config.json bleibt dagegen eine ausdrueckliche Dauer-Konfiguration.
  const legacyActive = configSource === 'legacy' && detection ? activePublicPorts(detection) : null;
  const legacyTcp = legacyActive ? config.tcpPorts.filter((p) => legacyActive.tcp.has(p)) : config.tcpPorts;
  const legacyUdp = legacyActive ? config.udpPorts.filter((p) => legacyActive.udp.has(p)) : config.udpPorts;
  const tcp = new Set([...catalog.PUBLIC_DEFAULT.tcp, ...(dashPublic ? [dash.port] : []), ...legacyTcp, ...named.flatMap((n) => n.tcp)]);
  for (const p of ssh) tcp.delete(p); // SSH hat eine eigene, strenger begrenzte Regel
  // Bisherige Umgebungsvariablen des Firewall-Scripts gelten weiter (zusaetzlich zur config.json).
  const envTcp = String(env.SERVNIX_ALLOW_TCP_PORTS || '').split(',').map((x) => Number(x.trim())).filter(fwConfig.isPort);
  for (const p of envTcp) if (!ssh.includes(p)) tcp.add(p);
  const udp = new Set([...catalog.PUBLIC_DEFAULT.udp, ...legacyUdp, ...named.flatMap((n) => n.udp)]);
  const trusted = [...new Set([...(config.trustedNetworks || catalog.DEFAULT_TRUSTED_NETWORKS), ...allowlist])];
  const envBridges = String(env.SERVNIX_FORWARD_BRIDGES || '').split(',').map((x) => x.trim()).filter((b) => /^[A-Za-z0-9_.-]{1,15}\*?$/.test(b));
  const containerForward = config.containerForward && String(env.SERVNIX_ALLOW_CONTAINER_FORWARD || '1') !== '0';
  return {
    sshPorts: ssh,
    tcpPublic: [...tcp].sort((a, b) => a - b),
    udpPublic: [...udp].sort((a, b) => a - b),
    trusted,
    trustedIsDefault: !config.trustedNetworks,
    allowlist,
    internal: config.internal,
    acknowledged: config.acknowledged,
    containerForward,
    bridges: [...new Set([...config.bridges, ...envBridges])],
    dashboard: { ...dash, public: dashPublic },
    configSource,
    legacyPrunedTcp: configSource === 'legacy' && legacyActive ? config.tcpPorts.filter((p) => !legacyActive.tcp.has(p)) : [],
    protected: { tcp: [...new Set([...catalog.PUBLIC_DEFAULT.tcp, ...ssh, ...(dashPublic ? [dash.port] : [])])].sort((a, b) => a - b), udp: [...catalog.PUBLIC_DEFAULT.udp] },
  };
}

/* ------------------------------------------------------------ Endpunkte */

/**
 * Programme, deren UDP-Sockets im ephemeren Portbereich nur zufaellige Quellports fuer
 * ausgehende Anfragen sind (Antworten kommen ueber "established" zurueck). Bewusst eng:
 * jeder andere UDP-Socket gilt als Dienst – lieber ein Blocker zu viel als ein Dienst weg.
 */
const CLIENT_PROCS = new Set(['systemd-resolve', 'systemd-resolved', 'chronyd', 'systemd-timesyn', 'dhclient', 'NetworkManager', 'ntpd',
  'named', 'unbound', 'pdns_recursor', 'kresd', 'dnsmasq', 'knotd', 'nsd']);

/** Erkannte, potenziell von aussen erreichbare Dienste – je proto/port zusammengefasst. */
function endpoints(detection) {
  const map = new Map();
  const add = (proto, port, bind, info) => {
    const k = `${proto}/${port}`;
    const e = map.get(k) || { proto, port, binds: new Set(), processes: new Set(), containers: new Set(), kinds: new Set(), via: new Set(), exposure: 'loopback' };
    e.binds.add(bind);
    const ex = exposureOf(bind);
    if (RANK[ex] > RANK[e.exposure]) e.exposure = ex;
    if (info.process) e.processes.add(info.process);
    if (info.container) e.containers.add(info.container);
    if (info.kind) e.kinds.add(info.kind);
    if (info.via) e.via.add(info.via);
    map.set(k, e);
  };
  const [lo, hi] = detection.ephemeralRange || [32768, 60999];
  const skipped = [];
  for (const s of detection.sockets) {
    if (s.proto === 'udp' && catalog.CLIENT_ONLY_UDP.has(s.port)) continue;
    const comm = s.process ? s.process.comm : null;
    if (s.proto === 'udp' && s.port >= lo && s.port <= hi && !s.kernel && s.process && CLIENT_PROCS.has(comm)) {
      // zufaelliger Quellport eines Resolvers/Zeitdienstes, kein eingehender Dienst
      if (exposureOf(s.address) !== 'loopback') skipped.push({ proto: 'udp', port: s.port, process: comm, reason: 'client-socket' });
      continue;
    }
    add(s.proto, s.port, s.address, {
      process: comm === 'docker-proxy' ? null : comm,
      kind: comm === 'docker-proxy' ? 'docker' : s.kernel ? 'kernel' : null,
      via: comm === 'docker-proxy' ? 'docker' : 'socket',
    });
  }
  for (const p of detection.docker.proxies) add(p.proto, p.hostPort, p.hostIp, { kind: 'docker', via: 'docker' });
  for (const c of detection.docker.containers) {
    for (const p of c.ports) add(p.proto, p.hostPort, p.hostIp, { container: c.name, kind: /mailcow/i.test(c.project || c.name) ? 'mailcow' : 'docker', via: 'docker' });
  }
  for (const w of detection.wireguard) if (w.port) add('udp', w.port, '0.0.0.0', { kind: 'wireguard', process: `WireGuard ${w.iface}`, via: 'wireguard' });
  const d = detection.dashboard;
  if (d && exposureOf(d.bind) !== 'loopback') add('tcp', d.port, d.bind, { kind: 'dashboard', process: 'Servnix-Dashboard', via: 'config' });

  const list = [...map.values()].map((e) => ({
    proto: e.proto, port: e.port, exposure: e.exposure, binds: [...e.binds].sort(),
    processes: [...e.processes].sort(), containers: [...e.containers].sort(), kinds: [...e.kinds].sort(), via: [...e.via].sort(),
    label: describe(e),
  })).sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
  return { list, skipped };
}

function describe(e) {
  const parts = [];
  const known = catalog.label(e.proto, e.port);
  if (e.kinds.has('mailcow')) parts.push('Mailcow');
  if (e.kinds.has('wireguard')) parts.push('WireGuard');
  if (e.kinds.has('dashboard')) parts.push('Servnix-Dashboard');
  if (known && !parts.includes(known)) parts.push(e.port < 1024 || e.kinds.size ? known : `typisch: ${known}`);
  const procs = [...e.processes].filter((p) => !/^WireGuard |^Servnix-Dashboard$/.test(p));
  if (procs.length) parts.push(`Prozess ${procs.join(', ')}`);
  const cont = [...e.containers];
  if (cont.length) parts.push(`Container ${cont.slice(0, 3).join(', ')}${cont.length > 3 ? ' …' : ''}`);
  if (e.kinds.has('kernel') && !e.kinds.has('wireguard')) parts.push('Kernel-Socket (z. B. WireGuard/VXLAN)');
  if (!parts.length) parts.push(`unbekannter ${e.proto.toUpperCase()}-Dienst`);
  return parts.join(' · ');
}

/* ------------------------------------------------------------ Pruefung */

function cidrOfBind(address) {
  const a = ipToBig(address);
  if (!a) return null;
  if (a.fam === 4) return `${address.replace(/^::ffff:/i, '').split('.').slice(0, 3).join('.')}.0/24`;
  return null;
}

function cmdFor(proto, port) {
  return `sudo ./scripts/servnix-firewall.sh ${proto === 'udp' ? 'allow-udp-port' : 'allow-port'} ${port}`;
}

function isDnsPort(proto, port) {
  return (proto === 'tcp' && catalog.DNS_TCP.includes(port)) || (proto === 'udp' && catalog.DNS_UDP.includes(port));
}

function check(detection, config, env = process.env, opts = {}) {
  const plan = buildPlan(config, detection, env, opts);
  const { list, skipped } = endpoints(detection);
  const pub = { tcp: new Set([...plan.tcpPublic, ...plan.sshPorts]), udp: new Set(plan.udpPublic) };
  const blockers = []; const warnings = []; const results = [];
  const ack = (e) => plan.acknowledged.find((a) => a.proto === e.proto && a.port === e.port);
  const internal = (e) => plan.internal.filter((i) => i.proto === e.proto && i.port === e.port);

  for (const e of list) {
    let status; let reason = null; let suggestion = null;
    const isDocker = e.via.includes('docker');
    if (e.exposure === 'loopback') status = 'local';
    else if (pub[e.proto].has(e.port)) status = 'open';
    else if (internal(e).length) { status = 'internal'; warnings.push({ code: 'internal-only', proto: e.proto, port: e.port, service: e.label, detail: internal(e).flatMap((i) => i.from).join(', '), message: `${e.label} (${e.proto.toUpperCase()} ${e.port}) ist nur aus ${internal(e).flatMap((i) => i.from).join(', ')} erreichbar.` }); }
    else if (e.exposure === 'lan' && e.binds.every((b) => plan.trusted.some((c) => inCidr(b, c)))) status = 'lan';
    else if (ack(e)) status = 'acknowledged';
    else {
      status = 'blocked';
      if (e.exposure === 'lan') {
        const c = e.binds.map(cidrOfBind).filter(Boolean);
        reason = 'lan-not-trusted';
        suggestion = { internal: { proto: e.proto, port: e.port, from: c.length ? [...new Set(c)] : ['10.0.0.0/8'] } };
      } else if (isDnsPort(e.proto, e.port) && !(config.services || []).includes('dns')) {
        status = 'blocked';
        reason = 'public-dns-not-configured';
        suggestion = { services: ['dns'] };
      } else {
        reason = 'port-not-allowed';
        suggestion = e.proto === 'udp' ? { udpPorts: [e.port] } : { tcpPorts: [e.port] };
      }
    }
    if (isDocker && status !== 'local' && status !== 'acknowledged' && !plan.containerForward) {
      status = 'blocked'; reason = 'container-forward-off'; suggestion = { containerForward: true };
    }
    if (isDocker && status !== 'local' && status !== 'acknowledged' && plan.containerForward && !plan.bridges.some((b) => b === 'br-*' || b === 'docker0')) {
      warnings.push({ code: 'bridge-unknown', proto: e.proto, port: e.port, service: e.label, message: `${e.label}: Docker-Port ${e.port}, aber weder "docker0" noch "br-*" wird weitergeleitet – bitte pruefen.` });
    }
    const r = { ...e, status, reason, suggestion };
    results.push(r);
    if (status === 'blocked') {
      if (e.exposure === 'public') {
        warnings.push({
          code: 'public-service-not-configured',
          proto: e.proto, port: e.port, service: e.label,
          detail: reason === 'public-dns-not-configured' ? 'public-dns-explicit-config-required' : 'explicit-public-rule-required',
          message: reason === 'public-dns-not-configured'
            ? `${e.label} (${e.proto.toUpperCase()} ${e.port}) ist oeffentlich gebunden, aber kein oeffentlicher DNS-Dienst ist ausdruecklich konfiguriert.`
            : `${e.label} (${e.proto.toUpperCase()} ${e.port}) ist oeffentlich gebunden, aber nicht ausdruecklich freigegeben; bitte Bedarf pruefen.`,
        });
      }
      blockers.push({
        proto: e.proto, port: e.port, service: e.label, exposure: e.exposure, reason, suggestion,
        command: reason === 'port-not-allowed' ? cmdFor(e.proto, e.port) : null,
        message: reason === 'container-forward-off'
          ? `${e.label} (${e.proto.toUpperCase()} ${e.port}) laeuft in Docker, aber die Container-Weiterleitung ist aus.`
          : reason === 'lan-not-trusted'
            ? `${e.label} (${e.proto.toUpperCase()} ${e.port}) lauscht im LAN (${e.binds.join(', ')}), das Netz ist aber nicht freigegeben.`
            : reason === 'public-dns-not-configured'
              ? `${e.label} (${e.proto.toUpperCase()} ${e.port}) ist oeffentlich gebunden. Fuer DNS muss services:["dns"] oder eine explizite DNS-Portfreigabe konfiguriert werden.`
              : `${e.label} (${e.proto.toUpperCase()} ${e.port}) waere nach der Aktivierung von aussen nicht mehr erreichbar.`,
      });
    }
  }

  // Hinweise: erwartete Dienste ohne passenden Socket (nie Grund fuer eine Sperre)
  const present = new Set(list.map((e) => `${e.proto}/${e.port}`));
  for (const u of detection.systemd.units || []) {
    const k = catalog.SYSTEMD_SERVICES.find((s) => s.re.test(u));
    if (!k) continue;
    for (const [p, port] of k.expect) {
      if (!present.has(`${p}/${port}`) && !(k.kind === 'ssh' && plan.sshPorts.some((sp) => present.has(`tcp/${sp}`)))) {
        warnings.push({ code: 'service-not-listening', proto: p, port, service: `${k.name} (${u})`, message: `${k.name} (${u}) laeuft, lauscht aber nicht erkennbar auf ${p.toUpperCase()} ${port}.` });
      }
    }
  }
  if (detection.mailcow.detected) {
    const miss = catalog.MAILCOW_PORTS.filter(([p, port]) => !present.has(`${p}/${port}`));
    if (miss.length) warnings.push({ code: 'mailcow-ports', service: 'Mailcow', detail: miss.map(([p, port]) => `${p.toUpperCase()} ${port}`).join(', '), message: `Mailcow erkannt, aber nicht veroeffentlicht: ${miss.map(([p, port]) => `${p.toUpperCase()} ${port}`).join(', ')}.` });
  }
  for (const w of detection.wireguard) if (!w.port) warnings.push({ code: 'wireguard-port-unknown', service: `WireGuard ${w.iface}`, message: `WireGuard-Schnittstelle ${w.iface} gefunden, Port unbekannt (als root pruefen: wg show ${w.iface} listen-port).` });
  if (detection.sources.processes !== 'ok') warnings.push({ code: 'partial-process-info', message: 'Prozess-Zuordnung unvollstaendig (ohne root). Die Pruefung der Ports selbst ist vollstaendig.' });
  if (detection.sources.docker !== 'ok' && (detection.docker.proxies.length || (detection.systemd.units || []).some((u) => /^docker\.service$/.test(u)))) warnings.push({ code: 'docker-unavailable', detail: detection.docker.reason || null, message: `Docker laeuft, ist aber nicht abfragbar (${detection.docker.reason || 'unbekannt'}). Veroeffentlichte Ports werden ueber docker-proxy und Sockets erkannt.` });
  if (detection.sources.proc !== 'ok') blockers.push({ code: 'no-detection', reason: 'detection-unavailable', service: '/proc/net', message: '/proc/net ist nicht lesbar – ohne Erkennung wird die Firewall nicht aktiviert.' });

  const proposal = blockers.some((b) => b.reason === 'detection-unavailable') ? null : propose(config, blockers);
  return { ok: blockers.length === 0, blockers, warnings, endpoints: results, skipped, plan, proposal };
}

/** Vorschlag: Konfiguration + fehlende Regeln. Wird NIE automatisch uebernommen. */
function propose(config, blockers) {
  if (!blockers.length) return null;
  const next = JSON.parse(JSON.stringify(config));
  for (const b of blockers) {
    const s = b.suggestion || {};
    if (s.tcpPorts) next.tcpPorts = [...new Set([...next.tcpPorts, ...s.tcpPorts])].sort((a, c) => a - c);
    if (s.udpPorts) next.udpPorts = [...new Set([...next.udpPorts, ...s.udpPorts])].sort((a, c) => a - c);
    if (s.services) next.services = [...new Set([...next.services, ...s.services])].sort();
    if (s.internal) next.internal = [...next.internal, s.internal];
    if (s.containerForward) next.containerForward = true;
  }
  const validated = fwConfig.validate(next);
  return { config: validated, hash: configHash(validated), changes: blockers.map((b) => ({ proto: b.proto, port: b.port, service: b.service, suggestion: b.suggestion })) };
}

function configHash(config) {
  return crypto.createHash('sha256').update(JSON.stringify(fwConfig.validate(config))).digest('hex').slice(0, 16);
}

module.exports = { buildPlan, check, endpoints, propose, configHash, inCidr, exposureOf, sshPortsOf };
