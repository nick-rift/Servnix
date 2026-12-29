'use strict';

/**
 * allowlist.js - zentrale Management-Allowlist (Selbstaussperr-Schutz).
 *
 * Unterstuetzt vier Schreibweisen pro Eintrag in GUARD_ALLOWLIST / SHIELD_ALLOW:
 *   - exakte IP:      "203.0.113.5"
 *   - CIDR-Bereich:   "203.0.113.0/24"
 *   - IP-Praefix:     "203.0.113."       (alles, was so anfaengt)
 *   - DDNS-Hostname:  "zuhause.duckdns.org"  (beste Loesung bei wechselnder IP)
 *
 * Ein Admin mit taeglich wechselnder Provider-IP traegt am besten einen DDNS-
 * Hostnamen ein: Servnix loest ihn regelmaessig zur AKTUELLEN IP (v4 und v6)
 * auf und haelt sie in der Allowlist - so sperrt man sich nie aus, egal wie oft
 * der Anbieter die IP wechselt. Die Aufloesung ist gecached (kein DNS im
 * Hot-Path); refreshHostnames() aktualisiert sie beim Start und periodisch.
 */

const dns = require('dns').promises;
const net = require('net');

// hostname -> { ips:Set<string>, at:ISO }. Nur aufgeloeste Namen matchen.
const resolvedCache = new Map();

function splitEnv(value) {
  return (value || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** GUARD_ALLOWLIST (wird ueberall fuer Auto-Sperren ausgewertet). */
function guardList() {
  return splitEnv(process.env.GUARD_ALLOWLIST);
}

/** Management-Allowlist fuer den Shield-Lockdown: SHIELD_ALLOW hat Vorrang. */
function shieldList() {
  return splitEnv(process.env.SHIELD_ALLOW || process.env.GUARD_ALLOWLIST);
}

function ipToInt(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const octet of parts) {
    const x = Number(octet);
    if (!Number.isInteger(x) || x < 0 || x > 255) return null;
    n = n * 256 + x;
  }
  return n >>> 0;
}

function inCidr(ip, cidr) {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  const ipVersion = net.isIP(String(ip));
  const baseVersion = net.isIP(String(base));
  if (ipVersion === 4 && baseVersion === 4) {
    const ipN = ipToInt(ip);
    const baseN = ipToInt(base);
    if (ipN === null || baseN === null || !(bits >= 0 && bits <= 32)) return false;
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (ipN & mask) === (baseN & mask);
  }
  if (ipVersion === 6 && baseVersion === 6) {
    const ipN = ipv6ToBigInt(ip);
    const baseN = ipv6ToBigInt(base);
    if (ipN === null || baseN === null || !(bits >= 0 && bits <= 128)) return false;
    if (bits === 0) return true;
    const mask = ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - bits)) - 1n);
    return (ipN & mask) === (baseN & mask);
  }
  return false;
}

/** Wandelt ein gültiges IPv6-Literal in eine 128-Bit-Zahl für CIDR-Vergleiche. */
function ipv6ToBigInt(ip) {
  if (net.isIP(String(ip)) !== 6) return null;
  let value = String(ip).toLowerCase();
  // IPv4-embedded IPv6 (z.B. ::ffff:192.0.2.1) auf zwei Hextets erweitern.
  if (value.includes('.')) {
    const colon = value.lastIndexOf(':');
    const v4 = value.slice(colon + 1);
    const n = ipToInt(v4);
    if (colon < 0 || n === null) return null;
    value = value.slice(0, colon + 1) + ((n >>> 16).toString(16)) + ':' + (n & 0xffff).toString(16);
  }
  const sides = value.split('::');
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  let parts;
  if (sides.length === 1) {
    if (left.length !== 8) return null;
    parts = left;
  } else {
    const zeros = 8 - left.length - right.length;
    if (zeros < 1) return null;
    parts = [...left, ...Array(zeros).fill('0'), ...right];
  }
  if (parts.length !== 8 || parts.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  return parts.reduce((acc, part) => (acc << 16n) + BigInt(parseInt(part, 16)), 0n);
}

/** Ist der Eintrag ein Hostname (DDNS) statt IP/CIDR/Praefix? */
function isHostname(entry) {
  if (!entry || entry.includes('/') || entry.endsWith('.')) return false;
  if (/:/.test(entry)) return false; // IPv6-Literal
  return /[a-zA-Z]/.test(entry) && entry.includes('.'); // enthaelt Buchstaben + Punkt
}

/** Passt eine IP auf einen einzelnen Allowlist-Eintrag? */
function matchEntry(ip, entry) {
  if (!ip || !entry) return false;
  if (isHostname(entry)) {
    const c = resolvedCache.get(entry);
    return c ? c.ips.has(String(ip)) : false; // nur aufgeloeste IPs matchen
  }
  if (entry.includes('/')) return inCidr(ip, entry);
  if (entry.endsWith('.')) return String(ip).startsWith(entry);
  if (net.isIP(String(ip)) === 6 && net.isIP(String(entry)) === 6) {
    return ipv6ToBigInt(ip) === ipv6ToBigInt(entry);
  }
  return String(ip) === entry;
}

/**
 * Loest alle DDNS-Hostnamen aus GUARD_ALLOWLIST/SHIELD_ALLOW auf (v4 + v6) und
 * aktualisiert den Cache. Fehlgeschlagene Aufloesungen behalten den letzten
 * bekannten Stand (kein Aussperren durch eine kurze DNS-Stoerung).
 */
async function refreshHostnames(resolver) {
  // resolver injizierbar fuer Tests; Standard ist echtes DNS (A + AAAA).
  const resolve4 = (resolver && resolver.resolve4) || dns.resolve4;
  const resolve6 = (resolver && resolver.resolve6) || dns.resolve6;
  const names = new Set([...guardList(), ...shieldList()].filter(isHostname));
  // Entfernte Namen aus dem Cache raeumen.
  for (const key of resolvedCache.keys()) if (!names.has(key)) resolvedCache.delete(key);
  for (const name of names) {
    const ips = new Set();
    for (const fn of [resolve4, resolve6]) {
      try {
        const addrs = await fn(name);
        for (const a of addrs) ips.add(a);
      } catch {
        /* dieser Record-Typ fehlt oder DNS-Fehler - anderen Typ trotzdem versuchen */
      }
    }
    if (ips.size > 0) {
      resolvedCache.set(name, { ips, at: new Date().toISOString() });
    } else if (!resolvedCache.has(name)) {
      resolvedCache.set(name, { ips: new Set(), at: null }); // noch nie aufgeloest
    }
    // bei Fehlschlag mit vorhandenem Cache: alten Stand behalten
  }
  return [...resolvedCache.entries()].map(([name, v]) => ({ name, ips: [...v.ips], at: v.at }));
}

/** Aktuell aufgeloeste Hostname-IPs (flach) - fuer Anzeige/nft. */
function resolvedIps() {
  const out = new Set();
  for (const { ips } of resolvedCache.values()) for (const ip of ips) out.add(ip);
  return [...out];
}

/** Steht die IP auf der (Guard-)Allowlist? */
function isAllowlisted(ip, list) {
  const entries = Array.isArray(list) ? list : guardList();
  return entries.some((entry) => matchEntry(ip, entry));
}

/**
 * Wandelt einen Allowlist-Eintrag in eine fuer nftables gueltige Adresse um.
 * nft kennt exakte IPs und CIDR, aber kein "203.0.113." - ein Praefix wird
 * darum zur passenden CIDR erweitert ("203.0.113." -> "203.0.113.0/24").
 */
function toNftAddr(entry) {
  if (!entry) return null;
  if (isHostname(entry)) return null; // Hostnamen werden ueber resolvedIps expandiert
  if (entry.includes('/')) return entry;
  if (entry.endsWith('.')) {
    const parts = entry.split('.').filter(Boolean);
    if (parts.length < 1 || parts.length > 3) return null;
    const bits = parts.length * 8;
    while (parts.length < 4) parts.push('0');
    return parts.join('.') + '/' + bits;
  }
  return entry;
}

/**
 * Shield-Allowlist als nft-taugliche Adressliste: Praefixe -> CIDR, Hostnamen
 * -> ihre aktuell aufgeloesten IPs. So erreicht dich ein Lockdown nie, auch
 * wenn deine IP ueber DDNS wechselt.
 */
function shieldNftList() {
  const hasHostname = shieldList().some(isHostname);
  const direct = shieldList().map(toNftAddr).filter(Boolean);
  const resolved = hasHostname ? resolvedIps() : [];
  return [...new Set([...direct, ...resolved])];
}

module.exports = {
  guardList,
  shieldList,
  shieldNftList,
  isAllowlisted,
  matchEntry,
  inCidr,
  ipv6ToBigInt,
  toNftAddr,
  isHostname,
  refreshHostnames,
  resolvedIps,
};
