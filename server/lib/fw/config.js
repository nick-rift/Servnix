'use strict';
/**
 * fw/config.js – ausdrueckliche Konfiguration der Servnix-Firewall.
 *
 * Datei: <SERVNIX_FW_DIR>/config.json (Standard /etc/nftables.servnix, nur root, 0600).
 *
 *   {
 *     "version": 1,
 *     "tcpPorts": [8080],                 zusaetzlich oeffentlich erlaubte TCP-Ports
 *     "udpPorts": [51820],                zusaetzlich oeffentlich erlaubte UDP-Ports
 *     "services": ["wireguard"],          benannte Dienste (siehe catalog.NAMED_SERVICES)
 *     "sshPorts": [2222],                 weitere SSH-Ports (22 und erkannte sshd-Ports gelten immer)
 *     "trustedNetworks": ["10.8.0.0/24"], Netze mit vollem Zugriff (Standard: LAN-Bereiche)
 *     "internal": [{ "proto": "tcp", "port": 3306, "from": ["10.8.0.0/24"] }],
 *                                         interne Dienste: nur aus diesen Netzen erreichbar
 *     "acknowledged": [{ "proto": "udp", "port": 7777, "note": "..." }],
 *                                         bewusst NICHT erreichbar (der Nutzer hat das so entschieden)
 *     "containerForward": true,           Docker-/Mailcow-Bridges weiterleiten
 *     "bridges": ["docker0", "br-*"]
 *   }
 *
 * Fehlt die Datei, gelten sichere Standardwerte; eine vorhandene alte Portliste
 * (allowed-tcp-ports) wird als Legacy-Migration uebernommen. DNS-Ports und der
 * alternative Mailcow-HTTPS-Port 8443 werden aus dieser alten Liste nie automatisch
 * oeffentlich gemacht; dafuer ist eine neue config.json noetig. Jede Datei wird streng
 * geprueft (fail-closed):
 * unbekannte Felder, ungueltige Ports oder zu breite Netze (/0, < /8 bzw. < /16)
 * werden abgelehnt.
 */

const fs = require('fs');
const net = require('net');
const path = require('path');
const catalog = require('./catalog');

const VERSION = 1;
const FIELDS = new Set(['version', 'tcpPorts', 'udpPorts', 'services', 'sshPorts', 'trustedNetworks', 'internal', 'acknowledged', 'containerForward', 'bridges']);
const MAX_LIST = 256;

function fwDir(env = process.env) { return env.SERVNIX_FW_DIR || '/etc/nftables.servnix'; }
function configFile(env = process.env) { return path.join(fwDir(env), 'config.json'); }
function legacyPortsFile(env = process.env) { return path.join(fwDir(env), 'allowed-tcp-ports'); }

class ConfigError extends Error {
  constructor(message) { super(message); this.name = 'ConfigError'; }
}

function isPort(n) { return Number.isInteger(n) && n >= 1 && n <= 65535; }

function portList(v, field) {
  if (v == null) return [];
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new ConfigError(`${field}: Liste von Ports erwartet`);
  const out = v.map((x) => (typeof x === 'string' && /^\d+$/.test(x) ? Number(x) : x));
  for (const p of out) if (!isPort(p)) throw new ConfigError(`${field}: ungueltiger Port ${JSON.stringify(p)} (1-65535)`);
  return [...new Set(out)].sort((a, b) => a - b);
}

/** Prueft ein Netz "a.b.c.d/n" oder eine einzelne Adresse. Gibt normalisiert zurueck. */
function parseCidr(s, field) {
  if (typeof s !== 'string') throw new ConfigError(`${field}: Netz als Text erwartet`);
  const m = s.trim().match(/^([0-9a-fA-F:.]+)(?:\/(\d{1,3}))?$/);
  if (!m) throw new ConfigError(`${field}: ungueltiges Netz ${JSON.stringify(s)}`);
  const fam = net.isIP(m[1]);
  if (!fam) throw new ConfigError(`${field}: ungueltige Adresse ${JSON.stringify(m[1])}`);
  const max = fam === 4 ? 32 : 128;
  const prefix = m[2] == null ? max : Number(m[2]);
  if (prefix > max) throw new ConfigError(`${field}: ungueltige Praefixlaenge /${prefix}`);
  const min = fam === 4 ? 8 : 16;
  if (prefix < min) throw new ConfigError(`${field}: Netz ${s} ist zu breit (mindestens /${min}); "alles erlauben" ist nicht vorgesehen`);
  return { cidr: `${m[1].toLowerCase()}/${prefix}`, family: fam, address: m[1].toLowerCase(), prefix };
}

function netList(v, field) {
  if (v == null) return null;
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new ConfigError(`${field}: Liste von Netzen erwartet`);
  return [...new Set(v.map((x) => parseCidr(x, field).cidr))];
}

/** Interne Freigaben duerfen niemals ein beliebiges oeffentliches Netz erlauben. */
function isInternalAddress(address) {
  const v = String(address || '').toLowerCase();
  if (net.isIPv4(v)) {
    const [a, b] = v.split('.').map(Number);
    return a === 10 || a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127);
  }
  return v === '::1' || /^f[cd][0-9a-f]{2}:/.test(v) || /^fe[89ab][0-9a-f]:/.test(v);
}

function parseInternalCidr(s, field) {
  const parsed = parseCidr(s, field);
  if (!isInternalAddress(parsed.address)) {
    throw new ConfigError(`${field}: internes Netz muss privat, LAN, VPN, Loopback oder Link-Local sein`);
  }
  return parsed;
}

function internalNetList(v, field) {
  if (v == null) return null;
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new ConfigError(`${field}: Liste von Netzen erwartet`);
  return [...new Set(v.map((x) => parseInternalCidr(x, field).cidr))];
}

function proto(p, field) {
  if (p !== 'tcp' && p !== 'udp') throw new ConfigError(`${field}: proto muss "tcp" oder "udp" sein`);
  return p;
}

/** Validiert und normalisiert eine Konfiguration. Wirft ConfigError. */
function validate(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new ConfigError('Konfiguration muss ein Objekt sein');
  const unknown = Object.keys(raw).filter((k) => !FIELDS.has(k));
  if (unknown.length) throw new ConfigError(`Unbekannte Felder: ${unknown.join(', ')}`);
  if (raw.version != null && raw.version !== VERSION) throw new ConfigError(`Nicht unterstuetzte Version ${raw.version}`);
  const services = raw.services == null ? [] : raw.services;
  if (!Array.isArray(services)) throw new ConfigError('services: Liste erwartet');
  for (const s of services) if (!Object.prototype.hasOwnProperty.call(catalog.NAMED_SERVICES, s)) throw new ConfigError(`services: unbekannter Dienst ${JSON.stringify(s)} (bekannt: ${Object.keys(catalog.NAMED_SERVICES).join(', ')})`);
  const internal = raw.internal == null ? [] : raw.internal;
  if (!Array.isArray(internal) || internal.length > MAX_LIST) throw new ConfigError('internal: Liste erwartet');
  const acknowledged = raw.acknowledged == null ? [] : raw.acknowledged;
  if (!Array.isArray(acknowledged) || acknowledged.length > MAX_LIST) throw new ConfigError('acknowledged: Liste erwartet');
  const bridges = raw.bridges == null ? ['docker0', 'br-*'] : raw.bridges;
  if (!Array.isArray(bridges) || bridges.length > 64) throw new ConfigError('bridges: Liste erwartet');
  for (const b of bridges) if (typeof b !== 'string' || !/^[A-Za-z0-9_.-]{1,15}\*?$/.test(b)) throw new ConfigError(`bridges: ungueltiger Name ${JSON.stringify(b)}`);
  if (raw.containerForward != null && typeof raw.containerForward !== 'boolean') throw new ConfigError('containerForward: true oder false');

  return {
    version: VERSION,
    tcpPorts: portList(raw.tcpPorts, 'tcpPorts'),
    udpPorts: portList(raw.udpPorts, 'udpPorts'),
    services: [...new Set(services)].sort(),
    sshPorts: portList(raw.sshPorts, 'sshPorts'),
    trustedNetworks: netList(raw.trustedNetworks, 'trustedNetworks'), // null = Standard (LAN)
    internal: internal.map((e, i) => {
      const f = `internal[${i}]`;
      if (!e || typeof e !== 'object') throw new ConfigError(`${f}: Objekt erwartet`);
      const extra = Object.keys(e).filter((k) => !['proto', 'port', 'from', 'note'].includes(k));
      if (extra.length) throw new ConfigError(`${f}: unbekannte Felder ${extra.join(', ')}`);
      if (!isPort(e.port)) throw new ConfigError(`${f}: ungueltiger Port`);
      const from = internalNetList(e.from, `${f}.from`);
      if (!from || !from.length) throw new ConfigError(`${f}: from braucht mindestens ein Netz`);
      return { proto: proto(e.proto, f), port: e.port, from, note: typeof e.note === 'string' ? e.note.slice(0, 200) : undefined };
    }),
    acknowledged: acknowledged.map((e, i) => {
      const f = `acknowledged[${i}]`;
      if (!e || typeof e !== 'object' || !isPort(e.port)) throw new ConfigError(`${f}: { proto, port } erwartet`);
      return { proto: proto(e.proto, f), port: e.port, note: typeof e.note === 'string' ? e.note.slice(0, 200) : undefined };
    }),
    containerForward: raw.containerForward !== false,
    bridges: [...new Set(bridges)],
  };
}

function defaults() { return validate({}); }

/** Alte Portliste (eine Zahl je Zeile) lesen. */
const LEGACY_NEVER_AUTO_PUBLIC = new Set([...catalog.DNS_TCP, ...catalog.DNS_UDP, 8443]);
function readLegacyPorts(env = process.env, fsImpl = fs) {
  try {
    return fsImpl.readFileSync(legacyPortsFile(env), 'utf8').split('\n').map((l) => l.trim()).filter((l) => /^\d+$/.test(l)).map(Number).filter(isPort);
  } catch { return null; }
}

/**
 * Laedt die Konfiguration. { config, source: 'file'|'legacy'|'defaults', file }.
 * Eine kaputte oder zu offene Datei wirft (fail-closed) – es wird dann nichts angewendet.
 */
function load({ env = process.env, fsImpl = fs } = {}) {
  const file = configFile(env);
  let st = null;
  try { st = fsImpl.lstatSync(file); } catch { st = null; }
  if (st) {
    if (st.isSymbolicLink()) throw new ConfigError(`${file} ist ein Symlink – abgelehnt`);
    if ((st.mode & 0o022) !== 0) throw new ConfigError(`${file} ist fuer andere schreibbar – abgelehnt (chmod 600)`);
    let raw;
    try { raw = JSON.parse(fsImpl.readFileSync(file, 'utf8')); } catch (e) { throw new ConfigError(`${file} ist kein gueltiges JSON: ${e.message}`); }
    return { config: validate(raw), source: 'file', file };
  }
  const legacy = readLegacyPorts(env, fsImpl);
  if (legacy) {
    // Die alte Liste darf keine DNS- oder Mailcow-8443-Freigabe einschleusen.
    // Diese Ports brauchen eine ausdrueckliche neue Konfiguration.
    const tcpPorts = legacy.filter((p) => p !== 22 && !LEGACY_NEVER_AUTO_PUBLIC.has(p));
    return { config: validate({ tcpPorts }), source: 'legacy', file };
  }
  return { config: defaults(), source: 'defaults', file };
}

/** Schreibt atomar mit 0600. */
function save(config, { env = process.env, fsImpl = fs } = {}) {
  const c = validate(config);
  const dir = fwDir(env);
  fsImpl.mkdirSync(dir, { recursive: true, mode: 0o755 });
  const file = configFile(env);
  const tmp = `${file}.tmp-${process.pid}`;
  fsImpl.writeFileSync(tmp, JSON.stringify(c, null, 2) + '\n', { mode: 0o600 });
  fsImpl.renameSync(tmp, file);
  try { fsImpl.chmodSync(file, 0o600); } catch { /* egal */ }
  return c;
}

module.exports = { VERSION, ConfigError, validate, defaults, load, save, parseCidr, parseInternalCidr, fwDir, configFile, legacyPortsFile, isPort };
