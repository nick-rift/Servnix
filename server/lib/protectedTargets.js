'use strict';

/**
 * protectedTargets.js – geschuetzte IP-Adressen und Ports (Etappe 4).
 *
 * Eine einzige Stelle, die entscheidet, was NIE Ziel einer Aktion sein darf –
 * unabhaengig davon, ob die Aktion von Sentinel, Copilot oder einem Admin
 * vorgeschlagen wird. Nicht konfigurierbar abschaltbar.
 *
 *   Geschuetzte IPs:   Management-Allowlist (GUARD_ALLOWLIST / SHIELD_ALLOWLIST,
 *                      inkl. aufgeloester Hostnamen), Admin-IPs (Quell-IP der
 *                      freigebenden Anfrage + Socket-IP), TRUSTED_PROXIES,
 *                      eigene Server-IPs (Interfaces, SERVER_PUBLIC_IP/PUBLIC_IP,
 *                      ermittelte oeffentliche IP), private/LAN-/Loopback-/
 *                      Link-Local-/CGNAT-/ULA-/Multicast-Adressen.
 *   Geschuetzte Ports: SSH (22 + SSH_PORT/GUARD_SSH_PORT), Dashboard (PORT),
 *                      80/443 und alle Mail-Ports (sentinel/safety.protectedPorts).
 */

const os = require('os');
const net = require('net');
const allowlist = require('./allowlist');
const clientIp = require('./clientIp');
const { isPrivateIp } = require('./sentinel/eventModel');
const { protectedPorts, MAIL_PORTS, DNS_PORTS } = require('./sentinel/safety');

const norm = (ip) => clientIp.normalizeIp(ip);

function isSpecial(ip) {
  const v = norm(ip);
  if (!v) return true; // ungueltig = nie Ziel
  if (isPrivateIp(v)) return true;
  if (net.isIPv4(v)) {
    const [a] = v.split('.').map(Number);
    return a === 0 || a >= 224; // unspezifiziert, Multicast, reserviert/Broadcast
  }
  const l = v.toLowerCase();
  return l === '::' || l.startsWith('ff') || l.startsWith('::ffff:');
}

function interfaceIps() {
  const out = [];
  try {
    for (const list of Object.values(os.networkInterfaces() || {})) {
      for (const a of list || []) { const v = norm(a.address); if (v) out.push(v); }
    }
  } catch { /* keine Interfaces lesbar */ }
  return out;
}

function selfIps(env = process.env) {
  const ips = String(env.SERVER_PUBLIC_IP || env.PUBLIC_IP || '').split(',').map((s) => norm(s)).filter(Boolean);
  try { const c = require('./publicIp').current(); if (c && norm(c)) ips.push(norm(c)); } catch { /* egal */ }
  return [...new Set([...ips, ...interfaceIps()])];
}

/**
 * Prueft eine Ziel-IP. ctx: { adminIps: [], env, isAllowlisted, selfIps }
 * -> { protected: bool, reasons: [codes], details: [Text] }
 */
function checkIp(ip, ctx = {}) {
  const env = ctx.env || process.env;
  const v = norm(ip);
  const reasons = [];
  if (!v) return { protected: true, ip: null, reasons: ['invalid-ip'] };
  const isAllow = typeof ctx.isAllowlisted === 'function' ? ctx.isAllowlisted : (x) => allowlist.isAllowlisted(x);
  if (isAllow(v)) reasons.push('allowlist');
  if ((ctx.adminIps || []).map(norm).filter(Boolean).includes(v)) reasons.push('admin-ip');
  if (isSpecial(v)) reasons.push('private-lan-loopback');
  const tp = clientIp.parseTrustedProxies(env.TRUSTED_PROXIES);
  if (tp.entries && tp.entries.length && clientIp.isTrusted(v, tp.entries)) reasons.push('trusted-proxy');
  if ((ctx.selfIps || selfIps(env)).includes(v)) reasons.push('server-ip');
  return { protected: reasons.length > 0, ip: v, reasons };
}

/** Ist ein Port geschuetzt? -> { protected, reasons } */
function checkPort(port, env = process.env) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return { protected: true, port: null, reasons: ['invalid-port'] };
  const ssh = Number(env.SSH_PORT || env.GUARD_SSH_PORT || env.SERVNIX_SSH_PORT || 22) || 22;
  const dash = Number(env.DASHBOARD_PORT || env.PORT || 3000) || 3000;
  const reasons = [];
  if (n === 22 || n === ssh) reasons.push('ssh');
  if (n === dash) reasons.push('dashboard');
  if (n === 80 || n === 443) reasons.push('web');
  if (MAIL_PORTS.includes(n)) reasons.push('mail');
  if (DNS_PORTS.includes(n)) reasons.push('dns');
  return { protected: reasons.length > 0, port: n, reasons, list: protectedPorts(env) };
}

/** Admin-IPs einer Anfrage: aufgeloeste Client-IP und Socket-IP. */
function adminIpsOf(req) {
  const out = [];
  try { const c = clientIp.resolve(req); if (c && c.ip) out.push(c.ip); } catch { /* egal */ }
  try { const s = norm(req.socket && req.socket.remoteAddress); if (s) out.push(s); } catch { /* egal */ }
  return [...new Set(out)];
}

const REASON_TEXT = {
  'invalid-ip': 'keine gueltige IP-Adresse',
  allowlist: 'steht auf der Management-Allowlist',
  'admin-ip': 'ist die IP-Adresse des freigebenden Admins',
  'private-lan-loopback': 'ist eine private/LAN-/Loopback-/Sonderadresse',
  'trusted-proxy': 'ist ein vertrauenswuerdiger Proxy (TRUSTED_PROXIES)',
  'server-ip': 'ist eine eigene Server-IP',
  'invalid-port': 'kein gueltiger Port',
  ssh: 'SSH-/Management-Port',
  dashboard: 'Dashboard-Port',
  web: 'Website-Port (80/443)',
  mail: 'Mail-Port',
  dns: 'DNS-Port (53/853)',
};

module.exports = { checkIp, checkPort, adminIpsOf, selfIps, REASON_TEXT, MAIL_PORTS };
