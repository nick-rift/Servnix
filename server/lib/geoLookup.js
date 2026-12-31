'use strict';

/**
 * geoLookup.js – optionale Geo-IP-Anzeige. STANDARD: AUS.
 *
 * Ohne GEO_LOOKUP=true geht keine einzige Anfrage nach aussen. Ist es eingeschaltet,
 * werden oeffentliche IP-Adressen (nie private/LAN/Loopback) an einen Drittanbieter
 * uebertragen – ausschliesslich per HTTPS ueber den gehaerteten Client
 * (ai/httpClient: TLS-Pruefung immer an, DNS-Pinning, keine Redirects, nur oeffentliche
 * Ziele, Groessen- und Zeitlimit).
 *
 *   GEO_LOOKUP=true
 *   GEO_LOOKUP_URL=https://ipwho.is/{ip}        (Vorgabe; {ip} wird ersetzt)
 *
 * Die URL wird streng geprueft: https, kein Benutzer/Passwort, Port 443, Hostname (keine
 * IP-Literale, kein localhost/.local/.internal), genau ein {ip}-Platzhalter in Pfad/Query.
 */

const net = require('net');

const DEFAULT_URL = 'https://ipwho.is/{ip}';
const TTL_MS = 6 * 3600 * 1000;
const MAX_NEW_PER_CALL = 20;
const CONCURRENCY = 4;
const cache = new Map();

function enabled(env = process.env) {
  return String(env.GEO_LOOKUP || 'false').trim().toLowerCase() === 'true';
}

/** Prueft die URL-Vorlage. -> { ok, reason, host } */
function validateTemplate(template) {
  const t = String(template || '');
  if ((t.match(/\{ip\}/g) || []).length !== 1) return { ok: false, reason: 'placeholder', host: null };
  let u;
  try { u = new URL(t.replace('{ip}', '203.0.113.1')); } catch { return { ok: false, reason: 'invalid-url', host: null }; }
  if (u.protocol !== 'https:') return { ok: false, reason: 'https-required', host: u.hostname || null };
  if (u.username || u.password) return { ok: false, reason: 'credentials-in-url', host: u.hostname };
  if (u.port && u.port !== '443') return { ok: false, reason: 'port-not-allowed', host: u.hostname };
  const host = u.hostname.toLowerCase();
  if (net.isIP(host.replace(/^\[|\]$/g, ''))) return { ok: false, reason: 'ip-literal-not-allowed', host };
  if (!host.includes('.') || /(^|\.)(localhost|local|internal|lan|home|localdomain)$/.test(host)) return { ok: false, reason: 'host-not-allowed', host };
  if (!t.slice(t.indexOf('://') + 3).includes('/')) return { ok: false, reason: 'placeholder', host };
  const hostPart = t.slice(t.indexOf('://') + 3).split('/')[0];
  if (hostPart.includes('{ip}')) return { ok: false, reason: 'placeholder', host };
  return { ok: true, reason: null, host };
}

/** Status fuer Dashboard/API (ohne Anfrage nach aussen). */
function status(env = process.env) {
  const on = enabled(env);
  const v = validateTemplate(env.GEO_LOOKUP_URL || DEFAULT_URL);
  return {
    enabled: on,
    active: on && v.ok,
    provider: v.host,
    valid: v.ok,
    reason: on && !v.ok ? v.reason : null,
    // ehrlich: nur wenn wirklich aktiv, werden IPs uebertragen
    transfersIpsTo: on && v.ok ? v.host : null,
  };
}

function isPrivate(ip) {
  try { return require('./sentinel/eventModel').isPrivateIp(ip); } catch { return true; } // im Zweifel: nicht senden
}

/** Antworten gaengiger Anbieter auf ein Format bringen (ipwho.is, ipapi.co, ip-api-kompatibel). */
function normalize(j) {
  if (!j || typeof j !== 'object') return null;
  if (j.success === false || j.status === 'fail' || j.error === true) return null;
  const str = (v) => (typeof v === 'string' && v.length <= 120 ? v : null);
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : null);
  const country = str(j.country) || str(j.country_name);
  const out = {
    country,
    countryCode: str(j.countryCode) || str(j.country_code),
    city: str(j.city),
    org: str(j.org) || str(j.isp) || (j.connection && (str(j.connection.org) || str(j.connection.isp))) || str(j.as),
    lat: num(j.lat != null ? j.lat : j.latitude),
    lon: num(j.lon != null ? j.lon : j.longitude),
  };
  return country || out.countryCode ? out : null;
}

const EMPTY = Object.freeze({ country: null, countryCode: null, city: null, org: null });

/**
 * Geo-Daten fuer IPs. deps: { env, request, now } (request = ai/httpClient.request).
 * Deaktiviert oder ungueltige URL: {} und KEINE Anfrage.
 */
async function lookup(ips, deps = {}) {
  const env = deps.env || process.env;
  const st = status(env);
  const result = {};
  if (!st.active) return result;
  const template = env.GEO_LOOKUP_URL || DEFAULT_URL;
  const request = deps.request || require('./ai/httpClient').request;
  const now = deps.now ? deps.now() : Date.now();
  const missing = [];
  for (const raw of new Set(ips || [])) {
    const ip = String(raw || '').trim();
    if (!net.isIP(ip)) continue;
    if (isPrivate(ip)) { result[ip] = { country: 'Privat/LAN', countryCode: null, city: null, org: null }; continue; }
    const c = cache.get(ip);
    if (c && now - c.at < TTL_MS) result[ip] = c.data; else missing.push(ip);
  }
  const todo = missing.slice(0, MAX_NEW_PER_CALL);
  let i = 0;
  const worker = async () => {
    while (i < todo.length) {
      const ip = todo[i++];
      try {
        const r = await request({ url: template.replace('{ip}', encodeURIComponent(ip)), kind: 'cloud', method: 'GET',
          headers: { Accept: 'application/json' }, timeoutMs: 5000, maxBytes: 64 * 1024, env });
        const data = r && r.status === 200 ? (normalize(JSON.parse(r.body)) || EMPTY) : EMPTY;
        cache.set(ip, { at: now, data });
        result[ip] = data;
      } catch {
        /* Anbieter nicht erreichbar/abgelehnt: Anzeige "–", nichts weiter */
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, todo.length) }, worker));
  return result;
}

function _clearCache() { cache.clear(); }

module.exports = { enabled, status, validateTemplate, normalize, lookup, DEFAULT_URL, MAX_NEW_PER_CALL, _clearCache };
