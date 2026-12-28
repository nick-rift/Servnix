'use strict';

/**
 * allowlist.js - zentrale Management-Allowlist (Selbstaussperr-Schutz).
 *
 * Unterstuetzt drei Schreibweisen pro Eintrag in GUARD_ALLOWLIST / SHIELD_ALLOW:
 *   - exakte IP:      "203.0.113.5"
 *   - CIDR-Bereich:   "203.0.113.0/24"  (empfohlen bei wechselnder IP)
 *   - IP-Praefix:     "203.0.113."       (alles, was so anfaengt)
 *
 * Damit sperrt sich ein Admin mit taeglich wechselnder Provider-IP nicht aus:
 * er traegt einfach den gemeinsamen Anfang bzw. den Provider-Bereich ein.
 */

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
  const ipN = ipToInt(ip);
  const baseN = ipToInt(base);
  if (ipN === null || baseN === null || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (ipN & mask) === (baseN & mask);
}

/** Passt eine IP auf einen einzelnen Allowlist-Eintrag? */
function matchEntry(ip, entry) {
  if (!ip || !entry) return false;
  if (entry.includes('/')) return inCidr(ip, entry);
  if (entry.endsWith('.')) return String(ip).startsWith(entry);
  return String(ip) === entry;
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

/** Shield-Allowlist als nft-taugliche Adressliste (Praefixe -> CIDR). */
function shieldNftList() {
  return shieldList()
    .map(toNftAddr)
    .filter(Boolean);
}

module.exports = {
  guardList,
  shieldList,
  shieldNftList,
  isAllowlisted,
  matchEntry,
  inCidr,
  toNftAddr,
};
