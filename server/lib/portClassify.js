'use strict';

/**
 * Reine, testbare Port-Klassifizierung fuer die Firewall-Ansicht.
 *
 * WICHTIG: Dieses Modul fuehrt KEINE Befehle aus und aendert NICHTS an der
 * Firewall. Es nimmt bereits erhobene Rohdaten (ein Listening-Socket je Eintrag)
 * plus Kontext und leitet daraus Kategorie, Erreichbarkeit, Risiko und Zweck ab.
 * Die eigentliche Erhebung (ss, /proc, cgroups) liegt im Collector; das
 * tatsaechliche Schliessen eines Ports laeuft ausschliesslich ueber die
 * bestehende sichere Aktions-/Helper-API. Keine Sicherheitslogik nur im Frontend.
 */

// Standardports, die auf einem Webserver erwartbar sind.
const { MAIL_PORTS, DNS_PORTS } = require('./sentinel/safety');
const DEFAULT_EXPECTED = new Set([22, 80, 443]);

/** IP-Familie (4 oder 6) aus der Bind-Adresse. */
function ipFamily(host) {
  if (!host) return 4;
  const h = String(host).replace(/^\[|\]$/g, '').split('%')[0];
  if (h === '*' || h === '0.0.0.0') return 4;
  if (h === '::' || h === '::1') return 6;
  return h.includes(':') ? 6 : 4;
}

/** Loopback? (127.0.0.0/8 oder ::1) – von aussen nie erreichbar. */
function isLoopback(host) {
  if (!host) return false;
  const h = String(host).replace(/^\[|\]$/g, '').split('%')[0];
  return h === '::1' || h === 'localhost' || /^127\./.test(h);
}

/** An alle Interfaces gebunden? (0.0.0.0, *, ::) */
function isWildcard(host) {
  if (!host) return false;
  const h = String(host).replace(/^\[|\]$/g, '').split('%')[0];
  return h === '0.0.0.0' || h === '*' || h === '::';
}

/** Private/LAN-Adresse (RFC1918 / ULA / link-local)? */
function isPrivate(host) {
  if (!host) return false;
  const h = String(host).replace(/^\[|\]$/g, '').split('%')[0];
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^169\.254\./.test(h)) return true;        // link-local v4
  if (/^(fc|fd)[0-9a-f]{2}:/i.test(h)) return true; // ULA v6
  if (/^fe80:/i.test(h)) return true;             // link-local v6
  return false;
}

/** Docker/Podman-Bridge-Adresse? (typisch 172.17.x / 172.18.x) */
function isDockerBridge(host) {
  if (!host) return false;
  const h = String(host).replace(/^\[|\]$/g, '').split('%')[0];
  return /^172\.(1[7-9]|2\d|3[01])\./.test(h) || h === '172.17.0.1';
}

/**
 * Wie ist der Socket GEBUNDEN (unabhaengig von der Firewall)?
 * loopback | lan | public (wildcard/alle Interfaces) | external (feste oeffentliche IP)
 */
function binding(host) {
  if (isLoopback(host)) return 'loopback';
  if (isWildcard(host)) return 'public';
  if (isPrivate(host)) return 'lan';
  return 'external';
}

/**
 * Klassifiziert einen einzelnen Port-Datensatz.
 * @param {object} p roher Socket: {proto, host, port, process, pid, user, unit, container, cgroup}
 * @param {object} ctx {expected:Set|number[], blockedPorts:Set, allowedPorts:Set, managementPort, dashboardPort, firewallActive}
 */
function classifyPort(p, ctx = {}) {
  const expected = ctx.expected instanceof Set ? ctx.expected
    : new Set(Array.isArray(ctx.expected) ? ctx.expected : [...DEFAULT_EXPECTED]);
  const blocked = ctx.blockedPorts instanceof Set ? ctx.blockedPorts : new Set(ctx.blockedPorts || []);
  const allowed = ctx.allowedPorts instanceof Set ? ctx.allowedPorts : new Set(ctx.allowedPorts || []);
  const mgmt = ctx.managementPort || 22;
  const dash = ctx.dashboardPort || null;

  const family = ipFamily(p.host);
  const bind = binding(p.host);
  const isContainer = Boolean(p.container) || isDockerBridge(p.host) || /docker|containerd|libpod|kubepods/i.test(p.cgroup || '');
  const verified = Boolean(p.process || p.unit); // ohne Prozess/Unit: nicht verifiziert
  const isBlocked = blocked.has(p.port);
  const isExpected = expected.has(p.port) || allowed.has(p.port);

  // Tatsaechliche Erreichbarkeit (Bindung + Firewall zusammen):
  let reachability;
  if (bind === 'loopback') reachability = 'loopback';
  else if (isBlocked) reachability = 'blocked';
  else if (isContainer) reachability = 'container';
  else if (bind === 'lan') reachability = 'lan';
  else reachability = 'public'; // public/external, nicht blockiert

  // Primaere Kategorie (Sortier-Bucket der Ansicht):
  let category;
  if (reachability === 'loopback') category = 'loopback';
  else if (reachability === 'blocked') category = 'blocked';
  else if (reachability === 'container') category = 'container';
  else if (reachability === 'lan') category = 'lan';
  else if (!isExpected) category = 'unexpected'; // oeffentlich erreichbar + nicht erwartet
  else category = 'public';

  // Risiko:
  let risk;
  if (category === 'loopback' || category === 'blocked') risk = 'info';
  else if (category === 'container' || category === 'lan') risk = 'low';
  else if (category === 'unexpected') risk = 'high';
  else { // public + erwartet
    risk = p.port === mgmt ? 'medium' : 'low'; // Management offen = erhoehte Aufmerksamkeit
  }
  // Oeffentlich erreichbar, aber ohne verifizierten Dienst -> mindestens medium.
  if ((category === 'public' || category === 'unexpected') && !verified && risk !== 'high') risk = 'medium';

  // Zweck / Begruendung:
  const svc = p.unit || p.process || null;
  let purposeKey;
  if (!verified) purposeKey = 'unverified';
  else if (isContainer) purposeKey = 'container';
  else if (bind === 'loopback') purposeKey = 'loopback';
  else if (p.port === mgmt) purposeKey = 'management';
  else if (dash && p.port === dash) purposeKey = 'dashboard';
  else purposeKey = 'service';

  return {
    proto: p.proto,
    port: p.port,
    host: p.host,
    family,
    process: p.process || null,
    pid: p.pid != null ? p.pid : null,
    user: p.user || null,
    unit: p.unit || null,
    container: p.container || null,
    binding: bind,
    reachability,
    category,
    risk,
    expected: isExpected,
    verified,
    service: svc,
    purposeKey,
    isManagement: p.port === mgmt,
    isDashboard: Boolean(dash && p.port === dash),
  };
}

/** Klassifiziert eine Liste und entfernt Duplikate (gleicher proto+port+host). */
function classifyAll(rawPorts = [], ctx = {}) {
  const seen = new Set();
  const out = [];
  for (const p of rawPorts) {
    const key = `${p.proto}:${p.port}:${p.host}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(classifyPort(p, ctx));
  }
  return out;
}

/** Zusammenfassung fuer die Uebersicht. */
function summarize(classified = []) {
  const s = { total: classified.length, public: 0, loopback: 0, container: 0, unexpected: 0, lan: 0, blocked: 0, highRisk: 0 };
  for (const p of classified) {
    if (s[p.category] != null) s[p.category]++;
    if (p.risk === 'high') s.highRisk++;
  }
  return s;
}

const RISK_RANK = { info: 0, low: 1, medium: 2, high: 3 };

/** Sucht/filtert (reine Darstellung). query durchsucht Port, Prozess, User, Unit, Adresse, Container, PID. */
function filterPorts(list, { query = '', category = 'all', risk = 'all', proto = 'all', family = 'all' } = {}) {
  const q = String(query || '').trim().toLowerCase();
  return (list || []).filter((p) => {
    if (category !== 'all' && p.category !== category) return false;
    if (risk !== 'all' && p.risk !== risk) return false;
    if (proto !== 'all' && p.proto !== proto) return false;
    if (family !== 'all' && String(p.family) !== String(family)) return false;
    if (!q) return true;
    return [p.port, p.process, p.user, p.unit, p.host, p.container, p.pid, p.service]
      .filter((v) => v != null).some((v) => String(v).toLowerCase().includes(q));
  });
}

/** Sortiert (reine Darstellung). key: port|proto|process|user|category|risk|address */
function sortPorts(list, key = 'port', dir = 'asc') {
  const mul = dir === 'desc' ? -1 : 1;
  const val = (p) => {
    switch (key) {
      case 'risk': return RISK_RANK[p.risk] ?? -1;
      case 'process': return (p.process || '').toLowerCase();
      case 'user': return (p.user || '').toLowerCase();
      case 'category': return p.category;
      case 'address': return p.host || '';
      case 'proto': return p.proto;
      default: return p.port;
    }
  };
  return [...(list || [])].sort((a, b) => {
    const va = val(a), vb = val(b);
    if (va < vb) return -1 * mul;
    if (va > vb) return 1 * mul;
    return (a.port - b.port) * mul;
  });
}

/**
 * Sichere SCHLIESS-VORSCHAU (fuehrt nichts aus). Erklaert, welche Regel/welcher
 * Dienst betroffen waere, Auswirkungen/Abhaengigkeiten, und schuetzt SSH,
 * Management und den Dashboard-Port.
 */
function closePreview(p, ctx = {}) {
  const mgmt = ctx.managementPort || 22;
  const dash = ctx.dashboardPort || null;
  const protectedReasons = [];
  if (p.port === mgmt || p.port === 22) protectedReasons.push('ssh_management');
  if (dash && p.port === dash) protectedReasons.push('dashboard');
  // gleiche Schutzziele wie der Pre-Apply-Guard: Website, Mail, DNS
  if (p.port === 80 || p.port === 443) protectedReasons.push('web');
  if (MAIL_PORTS.includes(p.port)) protectedReasons.push('mail');
  if (DNS_PORTS.includes(p.port)) protectedReasons.push('dns');
  if (p.reachability === 'loopback') protectedReasons.push('loopback_safe'); // nicht oeffentlich -> kein Schliessen noetig
  const isProtected = protectedReasons.length > 0;

  return {
    port: p.port,
    proto: p.proto,
    protected: isProtected,
    protectedReasons,
    // Welche Regel wuerde hinzugefuegt (Beschreibung, NICHT ausgefuehrt):
    rule: `nftables: eingehende ${String(p.proto).toUpperCase()}-Pakete an Port ${p.port} verwerfen (drop)`,
    affectedService: p.service || p.process || null,
    affectedUnit: p.unit || null,
    affectedContainer: p.container || null,
    dependencies: p.container ? ['container:' + p.container] : (p.unit ? ['systemd:' + p.unit] : []),
    impact: isProtected
      ? 'Blockiert — dieser Port ist geschuetzt (SSH/Management, Dashboard, Website 80/443, Mail, DNS oder nur lokal).'
      : `Der Dienst ${p.service || p.process || 'auf diesem Port'} waere von aussen nicht mehr erreichbar.`,
    requiresConfirmation: true,
    // Der tatsaechliche Schliessvorgang laeuft ueber die Aktions-/Helper-API mit
    // Backup, Healthcheck (managementIntact), Bestaetigung und Rollback.
    actionKind: 'close_port',
  };
}

module.exports = {
  DEFAULT_EXPECTED, ipFamily, isLoopback, isWildcard, isPrivate, isDockerBridge, binding,
  classifyPort, classifyAll, summarize, filterPorts, sortPorts, closePreview,
};
