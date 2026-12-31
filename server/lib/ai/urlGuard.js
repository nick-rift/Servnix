'use strict';

/**
 * ai/urlGuard.js – SSRF-Schutz fuer KI-Provider-Ziele.
 *
 * Harte Regeln (nicht abschaltbar):
 *   Cloud-Provider (kind 'cloud')
 *     - nur https://, keine Zugangsdaten, kein Query/Fragment in der Basis-URL
 *     - Port 443; andere Ports nur, wenn sie in AI_ALLOWED_PORTS stehen; 8006
 *       (Proxmox) und 0 nie
 *     - Hostname: gueltiger DNS-Name mit mindestens einem Punkt; keine internen
 *       Namen (localhost, *.local, *.internal, *.lan, *.home.arpa, ...)
 *     - JEDE aufgeloeste Adresse (alle A/AAAA) muss oeffentlich sein: kein
 *       Loopback, kein privates/LAN-Netz, kein Link-Local, keine Metadata-
 *       Adresse, kein CGNAT, kein Multicast/Reserviert, keine IPv4-in-IPv6-
 *       Schreibweise (mapped/compat/NAT64/6to4/Teredo), keine eigene
 *       Server-/Management-Adresse und nichts aus AI_BLOCKED_HOSTS.
 *     - Das Ergebnis nennt genau EINE gepruefte Adresse; der HTTP-Client
 *       verbindet sich nur mit dieser (kein zweiter DNS-Lookup -> Schutz gegen
 *       DNS-Rebinding).
 *   Lokaler Ollama (kind 'local-ollama')
 *     - nur wenn AI_OLLAMA_ALLOWED=true (nur per Server-Umgebung, nie per Dashboard)
 *     - exakt http://127.0.0.1:<port> (kein "localhost", kein ::1, kein LAN)
 *     - Port = AI_OLLAMA_PORT (Standard 11434); nie Dashboard-Port, 22, 8006
 *   Lokaler OpenAI-kompatibler Server (kind 'local-openai-compatible', z. B.
 *   LM Studio oder vLLM auf demselben Host)
 *     - nur wenn AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED=true UND
 *       AI_LOCAL_OPENAI_COMPATIBLE_PORT gesetzt ist (kein Standardport)
 *     - exakt http://127.0.0.1:<dieser Port>[/pfad]; LAN-Ziele nie
 *   Beide lokalen Ausnahmen sind nur per Environment freischaltbar, nie ueber
 *   das Dashboard.
 *
 * Das Modul fuehrt selbst keine HTTP-Anfrage aus.
 */

const net = require('net');
const os = require('os');
const dns = require('dns');

const MAX_URL_LENGTH = 2048;
const DNS_TIMEOUT_MS = 3000;
const OLLAMA_DEFAULT_PORT = 11434;
const NEVER_PORTS = new Set([0, 8006]);

/* ------------------------------------------------------------------ IPv4 */

function v4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
}

const V4_BLOCKS = [
  ['0.0.0.0', 8, 'unspecified'],
  ['10.0.0.0', 8, 'private'],
  ['100.64.0.0', 10, 'cgnat'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'],
  ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'reserved'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, 'reserved'],
  ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'benchmark'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
].map(([base, bits, cat]) => ({ base: v4ToInt(base), mask: bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0, cat }));

/** Bekannte Metadata-Endpunkte (teils oeffentliche Adressen!). */
const METADATA_V4 = new Set(['169.254.169.254', '169.254.170.2', '169.254.169.253', '100.100.100.200', '168.63.129.16', '192.0.0.192']);
const METADATA_V6 = new Set(['fd00:ec2::254', 'fd00:ec2::23']);
const METADATA_HOSTS = new Set(['metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal']);

function classifyV4(ip) {
  if (METADATA_V4.has(ip)) return 'metadata';
  const n = v4ToInt(ip);
  for (const b of V4_BLOCKS) if (((n & b.mask) >>> 0) === b.base) return b.cat;
  return null;
}

/* ------------------------------------------------------------------ IPv6 */

/** IPv6 -> 8 Gruppen (Zahlen). Erwartet eine gueltige Adresse ohne Zone. */
function expandV6(ip) {
  let s = ip.toLowerCase();
  let tail = [];
  const lastColon = s.lastIndexOf(':');
  const maybeV4 = s.slice(lastColon + 1);
  if (net.isIPv4(maybeV4)) {
    const n = v4ToInt(maybeV4);
    tail = [n >>> 16, n & 0xffff];
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const [head, rest] = s.split('::');
  const h = head ? head.split(':') : [];
  const r = rest !== undefined ? (rest ? rest.split(':') : []) : null;
  let groups;
  if (r === null) groups = h;
  else groups = [...h, ...Array(8 - h.length - r.length).fill('0'), ...r];
  const out = groups.map((g) => parseInt(g || '0', 16));
  if (tail.length) { out[6] = tail[0]; out[7] = tail[1]; }
  return out;
}

function groupsToV4(g6, g7) { return `${g6 >>> 8}.${g6 & 0xff}.${g7 >>> 8}.${g7 & 0xff}`; }

function canonicalV6(ip) {
  try { return new URL(`http://[${ip}]/`).hostname.slice(1, -1); } catch { return ip.toLowerCase(); }
}

function classifyV6(ip) {
  const canon = canonicalV6(ip);
  if (METADATA_V6.has(canon)) return 'metadata';
  const g = expandV6(ip);
  const allZeroUntil = (n) => g.slice(0, n).every((x) => x === 0);
  if (g.every((x) => x === 0)) return 'unspecified';
  if (allZeroUntil(7) && g[7] === 1) return 'loopback';
  if (allZeroUntil(5) && g[5] === 0xffff) return 'ipv4-mapped';
  if (allZeroUntil(6)) return 'ipv4-compatible';
  if (g[0] === 0x64 && g[1] === 0xff9b) return 'nat64';
  if ((g[0] & 0xfe00) === 0xfc00) return 'private';          // fc00::/7 ULA
  if ((g[0] & 0xffc0) === 0xfe80) return 'link-local';       // fe80::/10
  if ((g[0] & 0xffc0) === 0xfec0) return 'site-local';       // fec0::/10
  if ((g[0] & 0xff00) === 0xff00) return 'multicast';        // ff00::/8
  if ((g[0] & 0xe000) !== 0x2000) return 'reserved';         // nur 2000::/3 ist Global Unicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return 'documentation';
  if (g[0] === 0x2001 && g[1] === 0x0000) return 'teredo';
  if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0010) return 'reserved'; // ORCHID
  if (g[0] === 0x2001 && (g[1] & 0xfff0) === 0x0020) return 'reserved'; // ORCHIDv2
  if (g[0] === 0x2002) return '6to4';
  if (g[0] === 0x3fff && (g[1] & 0xf000) === 0x0000) return 'documentation'; // 3fff::/20
  return null;
}

/** Kategorie einer IP oder null (= oeffentlich). Ungueltig -> 'invalid'. */
function classifyIp(ip) {
  const s = String(ip || '').trim();
  const v = net.isIP(s);
  if (v === 4) return classifyV4(s);
  if (v === 6) return classifyV6(s);
  return 'invalid';
}

/* ------------------------------------------------------------------ Sperrlisten */

function inCidr(ip, cidr) {
  const [base, bitsRaw] = cidr.split('/');
  const v = net.isIP(ip);
  if (v !== net.isIP(base) || !v) return false;
  const max = v === 4 ? 32 : 128;
  const bits = bitsRaw === undefined ? max : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > max) return false;
  if (v === 4) {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((v4ToInt(ip) & mask) >>> 0) === ((v4ToInt(base) & mask) >>> 0);
  }
  const a = expandV6(ip); const b = expandV6(base);
  let left = bits;
  for (let i = 0; i < 8 && left > 0; i++) {
    const take = Math.min(16, left);
    const mask = take === 16 ? 0xffff : (0xffff << (16 - take)) & 0xffff;
    if ((a[i] & mask) !== (b[i] & mask)) return false;
    left -= take;
  }
  return true;
}

function splitList(raw) {
  return String(raw || '').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 200);
}

/** Eigene Interface-Adressen (Server selbst darf nie Ziel sein). */
function localAddresses() {
  const out = [];
  try {
    for (const list of Object.values(os.networkInterfaces())) {
      for (const a of list || []) out.push(String(a.address).split('%')[0]);
    }
  } catch { /* egal */ }
  return out;
}

/**
 * Zusaetzliche Sperren: AI_BLOCKED_HOSTS (IP, CIDR oder Hostname – z. B.
 * Proxmox), Management-Allowlist (GUARD_ALLOWLIST), eigene Interface-Adressen.
 */
function extraBlocks(env) {
  const ips = []; const hosts = new Set();
  for (const e of [...splitList(env.AI_BLOCKED_HOSTS), ...splitList(env.GUARD_ALLOWLIST)]) {
    const base = e.split('/')[0];
    if (net.isIP(base)) ips.push(e);
    else if (/^[a-z0-9.-]+$/i.test(e)) hosts.add(e.toLowerCase().replace(/\.$/, ''));
  }
  for (const a of localAddresses()) if (net.isIP(a)) ips.push(a);
  return { ips, hosts };
}

function blockedByExtra(ip, extra) {
  for (const c of extra.ips) if (inCidr(ip, c)) return true;
  return false;
}

/* ------------------------------------------------------------------ Hostnamen */

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const INTERNAL_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home', '.home.arpa', '.intranet', '.corp', '.private', '.localdomain', '.arpa', '.test', '.invalid', '.example'];

function hostnameProblem(host) {
  if (host.length > 253) return 'hostname-not-allowed';
  if (METADATA_HOSTS.has(host)) return 'ip-blocked:metadata';
  if (host === 'localhost' || !host.includes('.')) return 'hostname-not-allowed';
  if (INTERNAL_SUFFIXES.some((s) => host.endsWith(s))) return 'hostname-not-allowed';
  if (!host.split('.').every((l) => LABEL.test(l))) return 'hostname-not-allowed';
  if (/^[0-9.]+$/.test(host)) return 'hostname-not-allowed'; // kaputte Zahlen-Schreibweise
  return null;
}

/* ------------------------------------------------------------------ URL-Pruefung */

function allowedCloudPorts(env) {
  const set = new Set([443]);
  for (const p of splitList(env.AI_ALLOWED_PORTS)) {
    const n = Number(p);
    if (Number.isInteger(n) && n > 0 && n < 65536 && !NEVER_PORTS.has(n)) set.add(n);
  }
  return set;
}

function ollamaPort(env) {
  const n = Number(env.AI_OLLAMA_PORT || OLLAMA_DEFAULT_PORT);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : null;
}

/** Port eines lokalen OpenAI-kompatiblen Servers – nur explizit, kein Standard. */
function localCompatPort(env) {
  const n = Number(env.AI_LOCAL_OPENAI_COMPATIBLE_PORT);
  return Number.isInteger(n) && n > 0 && n < 65536 ? n : null;
}

function fail(reason, extra = {}) { return { ok: false, reason, ...extra }; }

/**
 * Syntaktische Pruefung ohne DNS.
 * @returns {{ok:true, url:URL, hostname:string, port:number, ipLiteral:boolean} | {ok:false, reason:string}}
 */
function checkUrl(raw, { kind = 'cloud', env = process.env } = {}) {
  if (typeof raw !== 'string' || !raw || raw.length > MAX_URL_LENGTH) return fail('invalid-url');
  if (/[\s\\\u0000-\u001f\u007f]/.test(raw)) return fail('invalid-url');
  let url;
  try { url = new URL(raw); } catch { return fail('invalid-url'); }
  if (url.username || url.password || /@/.test(raw.split('//')[1]?.split('/')[0] || '')) return fail('credentials-in-url');
  if (url.search || url.hash) return fail('query-not-allowed');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');

  if (kind === 'local-ollama' || kind === 'local-openai-compatible') {
    const isOllama = kind === 'local-ollama';
    const flag = isOllama ? env.AI_OLLAMA_ALLOWED : env.AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED;
    if (String(flag || '').toLowerCase() !== 'true') return fail(isOllama ? 'ollama-not-allowed' : 'local-not-allowed');
    if (url.protocol !== 'http:') return fail('scheme-not-allowed');
    if (host !== '127.0.0.1') return fail(isOllama ? 'ollama-host-must-be-127.0.0.1' : 'local-host-must-be-127.0.0.1');
    const want = isOllama ? ollamaPort(env) : localCompatPort(env);
    const port = Number(url.port || 80);
    const dash = Number(env.PORT || 0);
    if (!want || port !== want || NEVER_PORTS.has(port) || port === 22 || (dash && port === dash)) return fail('port-not-allowed');
    return { ok: true, url, hostname: host, port, ipLiteral: true };
  }

  if (kind !== 'cloud') return fail('invalid-kind');
  if (url.protocol !== 'https:') return fail('scheme-not-allowed');
  const port = Number(url.port || 443);
  if (NEVER_PORTS.has(port) || !allowedCloudPorts(env).has(port)) return fail('port-not-allowed');
  const extra = extraBlocks(env);
  if (net.isIP(host)) {
    const cat = classifyIp(host);
    if (cat) return fail(`ip-blocked:${cat}`);
    if (blockedByExtra(host, extra)) return fail('ip-blocked:configured');
    return { ok: true, url, hostname: host, port, ipLiteral: true };
  }
  const hp = hostnameProblem(host);
  if (hp) return fail(hp);
  if (extra.hosts.has(host)) return fail('hostname-blocked:configured');
  return { ok: true, url, hostname: host, port, ipLiteral: false };
}

function withTimeout(promise, ms) {
  let t;
  return Promise.race([
    promise.finally(() => clearTimeout(t)),
    new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error('dns-timeout'), { code: 'DNS_TIMEOUT' })), ms); }),
  ]);
}

function defaultLookup(host) {
  return dns.promises.lookup(host, { all: true, verbatim: true });
}

/**
 * Vollstaendige Pruefung inkl. DNS. Genau EIN Lookup; ALLE Adressen muessen
 * erlaubt sein. Ergebnis enthaelt die Adresse, mit der verbunden werden darf.
 */
async function resolveAndCheck(raw, { kind = 'cloud', env = process.env, lookup = defaultLookup, dnsTimeoutMs = DNS_TIMEOUT_MS } = {}) {
  const c = checkUrl(raw, { kind, env });
  if (!c.ok) return c;
  if (c.ipLiteral) return { ...c, address: c.hostname, family: net.isIP(c.hostname), addresses: [c.hostname] };
  let res;
  try {
    res = await withTimeout(Promise.resolve().then(() => lookup(c.hostname)), dnsTimeoutMs);
  } catch (e) {
    return fail(e && e.code === 'DNS_TIMEOUT' ? 'dns-timeout' : 'dns-failed');
  }
  const list = (Array.isArray(res) ? res : [res]).filter(Boolean)
    .map((r) => (typeof r === 'string' ? { address: r, family: net.isIP(r) } : { address: String(r.address), family: Number(r.family) || net.isIP(String(r.address)) }));
  if (!list.length) return fail('dns-empty');
  if (list.length > 32) return fail('dns-too-many');
  const extra = extraBlocks(env);
  for (const a of list) {
    const ip = a.address.split('%')[0];
    const cat = classifyIp(ip);
    if (cat) return fail(`ip-blocked:${cat}`, { blockedAddress: ip });
    if (blockedByExtra(ip, extra)) return fail('ip-blocked:configured', { blockedAddress: ip });
  }
  const first = list[0];
  return { ...c, address: first.address.split('%')[0], family: net.isIP(first.address.split('%')[0]), addresses: list.map((a) => a.address) };
}

module.exports = {
  checkUrl, resolveAndCheck, classifyIp, inCidr, expandV6,
  OLLAMA_DEFAULT_PORT, MAX_URL_LENGTH,
};
