'use strict';

/**
 * clientIp.js - ermittelt die normalisierte Quell-IP einer Anfrage.
 *
 * Grundsatz: Der Socket ist die Wahrheit. X-Forwarded-For wird NUR ausgewertet,
 * wenn die Verbindung von einem ausdruecklich konfigurierten Trusted Proxy
 * kommt (TRUSTED_PROXIES, kommagetrennte IPs/CIDRs, IPv4 und IPv6). Ohne diese
 * Einstellung kann ein Client seine IP nicht per Header faelschen.
 *
 * Auswertung von X-Forwarded-For (wenn der Socket-Peer vertrauenswuerdig ist):
 * von RECHTS nach links; jeder Eintrag, der selbst ein Trusted Proxy ist, wird
 * uebersprungen; der erste NICHT vertrauenswuerdige, gueltige Eintrag ist der
 * Client. Ein ungueltiger Eintrag beendet die Auswertung (dahinter steht nichts
 * Vertrauenswuerdiges mehr). Eintraege links davon - vom Client frei
 * waehlbar - werden nie verwendet.
 *
 * Normalisierung: IPv4-mapped IPv6 (::ffff:1.2.3.4) -> 1.2.3.4; IPv6 kanonisch
 * (kleingeschrieben, komprimiert); Zonen-IDs (%eth0), Klammern und Ports
 * werden entfernt. Ungueltiges -> null (nie ein erfundener Wert).
 *
 * Diese Funktion dient der Protokollierung. Bruteforce-Schutz, Rate-Limit und
 * Blockliste arbeiten unveraendert mit der Socket-IP.
 */

const net = require('net');
const { ipMatches } = require('./intrusionDetection');

const MAX_HEADER_LENGTH = 2048;
const MAX_HOPS = 20;

/** Rohwert -> kanonische IP oder null. */
function normalizeIp(value) {
  if (value == null) return null;
  let s = String(value).trim();
  if (!s || s.length > 100) return null;
  // [v6]:port oder [v6]
  const bracket = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(s);
  if (bracket) s = bracket[1];
  // v4:port
  const v4port = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(s);
  if (v4port) s = v4port[1];
  // Zonen-ID entfernen (fe80::1%eth0)
  const pct = s.indexOf('%');
  if (pct > 0) s = s.slice(0, pct);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s);
  if (mapped) s = mapped[1];
  const fam = net.isIP(s);
  if (fam === 4) return s.split('.').map((o) => String(Number(o))).join('.');
  if (fam === 6) {
    try {
      const host = new URL(`http://[${s}]/`).hostname; // kanonische Form
      const canon = host.replace(/^\[|\]$/g, '').toLowerCase();
      const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(canon);
      return m ? m[1] : canon;
    } catch {
      return null;
    }
  }
  return null;
}

function ipVersion(ip) {
  const fam = net.isIP(String(ip || ''));
  return fam === 0 ? null : fam;
}

/** TRUSTED_PROXIES -> { entries, invalid }. Nur gueltige IPs/CIDRs werden verwendet. */
function parseTrustedProxies(raw) {
  const entries = [];
  const invalid = [];
  for (const part of String(raw || '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const [base, prefix, extra] = part.split('/');
    const ip = normalizeIp(base);
    const fam = ip ? net.isIP(ip) : 0;
    const max = fam === 6 ? 128 : 32;
    const okPrefix = prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= max);
    if (!ip || extra !== undefined || !okPrefix) { invalid.push(part); continue; }
    entries.push(prefix === undefined ? ip : `${ip}/${Number(prefix)}`);
  }
  return { entries, invalid };
}

function isTrusted(ip, entries) {
  if (!ip || !entries || !entries.length) return false;
  return entries.some((e) => { try { return ipMatches(ip, e); } catch { return false; } });
}

/** Header -> Liste der Hops (Reihenfolge wie im Header: links = am weitesten entfernt). */
function forwardedHops(header) {
  const raw = Array.isArray(header) ? header.join(',') : String(header || '');
  if (!raw || raw.length > MAX_HEADER_LENGTH) return { hops: [], rejected: raw.length > MAX_HEADER_LENGTH };
  const hops = raw.split(',').map((s) => s.trim()).filter((s) => s.length);
  if (hops.length > MAX_HOPS) return { hops: [], rejected: true };
  return { hops, rejected: false };
}

/**
 * @returns {{ ip: string|null, version: 4|6|null, via: 'socket'|'x-forwarded-for', proxy: string|null }}
 */
function resolve(req, { env = process.env } = {}) {
  const socketIp = normalizeIp(req && req.socket ? req.socket.remoteAddress : null);
  const base = { ip: socketIp, version: ipVersion(socketIp), via: 'socket', proxy: null };
  const { entries } = parseTrustedProxies(env.TRUSTED_PROXIES);
  if (!entries.length || !isTrusted(socketIp, entries)) return base;

  const headers = (req && req.headers) || {};
  const { hops, rejected } = forwardedHops(headers['x-forwarded-for']);
  if (rejected || !hops.length) return base;

  let current = socketIp;
  let via = 'socket';
  for (let i = hops.length - 1; i >= 0; i--) {
    const hop = normalizeIp(hops[i]);
    if (!hop) break; // ungueltiger Eintrag: nicht weiter nach links vertrauen
    current = hop;
    via = 'x-forwarded-for';
    if (!isTrusted(hop, entries)) break; // erster nicht vertrauenswuerdiger Hop = Client
  }
  return { ip: current, version: ipVersion(current), via, proxy: via === 'socket' ? null : socketIp };
}

module.exports = { resolve, normalizeIp, ipVersion, parseTrustedProxies, isTrusted, forwardedHops, MAX_HEADER_LENGTH, MAX_HOPS };
