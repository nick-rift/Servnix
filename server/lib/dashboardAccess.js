'use strict';

/**
 * dashboardAccess.js – Etappe 8: sicherer Dashboard-Zugriff im Heimnetz.
 *
 * Konfiguration (alles optional, sichere Standards):
 *   DASHBOARD_BIND_ADDRESS     Interface, an das das Dashboard bindet. Standard: HOST,
 *                              sonst 127.0.0.1 (nur lokal / SSH-Tunnel). Keine IP im Code.
 *   DASHBOARD_PORT             Port. Standard: PORT, sonst 3000.
 *   DASHBOARD_ALLOWED_NETWORKS Komma-Liste aus IPs/CIDRs, die zugreifen duerfen.
 *                              Standard: private Netze (LAN, VPN, CGNAT/Tailscale, ULA).
 *                              Loopback ist immer erlaubt (lokale Verwaltung/Healthchecks).
 *   DASHBOARD_PUBLIC_ACCESS    false (Standard): Anfragen von oeffentlichen IPs werden
 *                              mit 403 abgewiesen – auch wenn sie in der Liste stehen.
 *
 * Die Client-IP kommt aus clientIp.resolve(): Socket-Adresse, hinter einem in
 * TRUSTED_PROXIES eingetragenen Proxy die weitergereichte Adresse.
 *
 * Auth, MFA, RBAC, CSRF/Origin und Sessions bleiben davon unberuehrt immer aktiv.
 * Ohne konfigurierte Anmeldung startet das Dashboard nicht auf einem anderen als
 * dem Loopback-Interface.
 */

const net = require('net');
const clientIp = require('./clientIp');
const { isPrivateIp } = require('./sentinel/eventModel');

const ALL_INTERFACES_WARNING = 'Listening on all interfaces can expose the dashboard to the internet.';
const DEFAULT_PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10'];
const LOOPBACK = ['127.0.0.0/8', '::1'];

function isLoopback(ip) { const v = clientIp.normalizeIp(ip); return !!v && clientIp.isTrusted(v, LOOPBACK); }

/** Konfiguration lesen und pruefen. -> { bind, port, allowed, allowedExplicit, publicAccess, errors[], warnings[] } */
function resolveConfig(env = process.env) {
  const errors = []; const warnings = [];
  const rawBind = String(env.DASHBOARD_BIND_ADDRESS || env.HOST || '127.0.0.1').trim();
  const bind = rawBind === 'localhost' ? '127.0.0.1' : rawBind;
  if (!net.isIP(bind)) errors.push(`DASHBOARD_BIND_ADDRESS ist keine IP-Adresse: "${rawBind.slice(0, 60)}"`);
  const rawPort = String(env.DASHBOARD_PORT || env.PORT || '3000').trim();
  const port = Number(rawPort);
  if (!/^\d+$/.test(rawPort) || port < 1 || port > 65535) errors.push(`DASHBOARD_PORT ist kein gueltiger Port: "${rawPort.slice(0, 20)}"`);
  const listRaw = String(env.DASHBOARD_ALLOWED_NETWORKS || '').trim();
  const parsed = clientIp.parseTrustedProxies(listRaw);
  if (parsed.invalid.length) errors.push(`DASHBOARD_ALLOWED_NETWORKS enthaelt ungueltige Eintraege: ${parsed.invalid.slice(0, 5).join(', ')}`);
  const allowedExplicit = parsed.entries.length > 0;
  const allowed = allowedExplicit ? parsed.entries : DEFAULT_PRIVATE;
  const pa = String(env.DASHBOARD_PUBLIC_ACCESS || 'false').trim().toLowerCase();
  if (!['true', 'false'].includes(pa)) errors.push('DASHBOARD_PUBLIC_ACCESS muss true oder false sein');
  const publicAccess = pa === 'true';
  const allInterfaces = bind === '0.0.0.0' || bind === '::';
  if (allInterfaces) warnings.push(ALL_INTERFACES_WARNING);
  if (net.isIP(bind) && !allInterfaces && !isLoopback(bind) && !isPrivateIp(bind) && !publicAccess) {
    warnings.push(`Das Dashboard bindet an eine oeffentliche Adresse (${bind}); Anfragen aus dem Internet werden abgewiesen (DASHBOARD_PUBLIC_ACCESS=false).`);
  }
  if (publicAccess) warnings.push('DASHBOARD_PUBLIC_ACCESS=true: Anfragen aus dem Internet sind erlaubt. Nur hinter VPN/Reverse-Proxy mit TLS empfohlen.');
  return { bind, port, allowed, allowedExplicit, publicAccess, allInterfaces, loopbackOnly: isLoopback(bind), errors, warnings };
}

/** Ist die Anmeldung so konfiguriert, dass ein Netzwerkzugriff sicher ist? */
function authConfigured(env = process.env) {
  const mode = String(env.AUTH_MODE || 'basic').toLowerCase();
  if (mode === 'session') return true; // Benutzerkonten + Sessions + CSRF
  return Boolean(String(env.DASHBOARD_PASSWORD_HASH || '').trim());
}

/** Darf diese Client-IP zugreifen? -> { allowed, ip, reason } */
function check(ip, cfg) {
  const v = clientIp.normalizeIp(ip);
  if (!v) return { allowed: false, ip: null, reason: 'unknown-client' };
  if (isLoopback(v)) return { allowed: true, ip: v, reason: 'loopback' };
  const isPublic = !isPrivateIp(v);
  if (isPublic && !cfg.publicAccess) return { allowed: false, ip: v, reason: 'public-access-disabled' };
  // Oeffentlicher Zugriff ohne eigene Liste: jede Adresse (Anmeldung bleibt Pflicht).
  if (isPublic && cfg.publicAccess && !cfg.allowedExplicit) return { allowed: true, ip: v, reason: 'public-access' };
  if (!clientIp.isTrusted(v, cfg.allowed)) return { allowed: false, ip: v, reason: 'network-not-allowed' };
  return { allowed: true, ip: v, reason: 'allowed-network' };
}

/** Express-Middleware: vor allem anderen; Abweisung ohne Details zur Konfiguration. */
function middleware(cfg, { env = process.env, onDeny = () => {} } = {}) {
  return (req, res, next) => {
    const { ip } = clientIp.resolve(req, { env });
    const r = check(ip, cfg);
    if (r.allowed) return next();
    try { onDeny(r); } catch { /* egal */ }
    if (req.path.startsWith('/api/')) return res.status(403).json({ error: 'network-not-allowed' });
    return res.status(403).type('text/plain').send('403 – Zugriff aus diesem Netz nicht erlaubt / access from this network is not allowed.');
  };
}

module.exports = { resolveConfig, authConfigured, check, middleware, isLoopback, ALL_INTERFACES_WARNING, DEFAULT_PRIVATE };
