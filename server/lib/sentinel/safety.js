'use strict';

/**
 * sentinel/safety.js - Sicherheitsfilter fuer Empfehlungen.
 *
 * Unverhandelbar (gilt fuer Sentinel heute und fuer Copilot/Decisions spaeter):
 *   - Jede Empfehlung hat auto:false. Es gibt hier keinen Weg zur Ausfuehrung.
 *   - Erlaubt sind NUR: observe | review | check_service | block_ip (einzelne IP).
 *     Alles andere (Port schliessen, Website/Webports sperren, SSH/Dashboard/
 *     Mail-Ports sperren, Emergency-Lockdown, Dienste stoppen, Benutzer/Passwoerter
 *     aendern, Skripte) wird hart auf "observe" zurueckgestuft.
 *   - block_ip wird herabgestuft fuer: Management-Allowlist, Admin-IP, private/
 *     LAN-/Loopback-Adressen, eigene Server-IPs, zu niedrige Konfidenz.
 *   - Geschuetzte Ports werden nie Ziel einer Empfehlung.
 *
 * Der Filter kann eine Empfehlung nur ABSCHWAECHEN, nie verstaerken.
 */

const { normalizeIp, isPrivateIp } = require('./eventModel');

const ALLOWED_TYPES = Object.freeze(['observe', 'review', 'check_service', 'block_ip']);
const MIN_BLOCK_CONFIDENCE = 0.6;
const SUGGESTED_TTL_SECONDS = 3600;
const MAIL_PORTS = [25, 110, 143, 465, 587, 993, 995, 4190];
const DNS_PORTS = [53, 853]; // DNS und DNS-over-TLS

/** Ports, die nie Ziel einer Empfehlung sein duerfen. */
function protectedPorts(env = {}) {
  const ssh = Number(env.SSH_PORT || env.GUARD_SSH_PORT || env.SERVNIX_SSH_PORT || 22) || 22;
  const dash = Number(env.DASHBOARD_PORT || env.PORT || 3000) || 3000;
  return [...new Set([22, ssh, dash, 80, 443, ...MAIL_PORTS, ...DNS_PORTS])].sort((a, b) => a - b);
}

function toType(response) {
  if (response === 'recommend:block_ip') return 'block_ip';
  return response;
}

/** Staerkste erlaubte Reaktion eines Scenarios fuer diese Detection. */
function candidate(detection, allowedResponse = []) {
  const types = allowedResponse.map(toType);
  if (types.includes('block_ip') && detection.entityType === 'sourceIp') return 'block_ip';
  if (types.includes('check_service')) return 'check_service';
  if (types.includes('review')) return 'review';
  return 'observe';
}

const TEXT = {
  observe: 'Beobachten. Keine Aenderung noetig, solange die Aktivitaet nicht zunimmt.',
  review: 'Manuell pruefen. Die Beobachtung ist auffaellig, eine automatische Massnahme waere aber nicht angemessen.',
  check_service: 'Betroffenen Dienst bzw. das Pruefziel manuell pruefen. Dienste werden nie automatisch neu gestartet oder gestoppt.',
  block_ip: 'Diese einzelne Quell-IP zeitlich begrenzt sperren - nur nach manueller Freigabe ueber das Aktions-Framework (Dry-Run, Backup, Healthcheck, Rollback).',
};

/**
 * Erzeugt die (gefilterte) Empfehlung fuer eine Detection.
 * ctx: { env, adminIp, selfIps: [], isAllowlisted: (ip)=>bool }
 */
function recommend(detection, scenario, ctx = {}) {
  const env = ctx.env || {};
  const downgrades = [];
  let type = candidate(detection, (scenario && scenario.allowedResponse) || []);
  if (!ALLOWED_TYPES.includes(type)) { downgrades.push(`Reaktion "${type}" ist nicht erlaubt`); type = 'observe'; }

  let target = null;
  if (type === 'block_ip') {
    const ip = normalizeIp(detection.entityKey);
    const selfIps = (ctx.selfIps || []).map(normalizeIp).filter(Boolean);
    const admin = normalizeIp(ctx.adminIp);
    const allowlisted = detection.allowlisted === true || (ip && typeof ctx.isAllowlisted === 'function' && ctx.isAllowlisted(ip));
    if (!ip) { downgrades.push('Keine gueltige Quell-IP'); type = 'review'; }
    else if (allowlisted) { downgrades.push('Quelle steht auf der Management-Allowlist - wird nie gesperrt'); type = 'review'; }
    else if (admin && ip === admin) { downgrades.push('Quelle ist die aktuelle Admin-IP - wird nie gesperrt'); type = 'review'; }
    else if (selfIps.includes(ip)) { downgrades.push('Quelle ist eine eigene Server-IP - wird nie gesperrt'); type = 'review'; }
    else if (isPrivateIp(ip)) { downgrades.push('Private/LAN-/Loopback-Adresse - koennte ein eigenes Geraet sein; bitte pruefen statt sperren'); type = 'review'; }
    else if (!(detection.confidence >= MIN_BLOCK_CONFIDENCE)) { downgrades.push(`Konfidenz ${detection.confidence} unter ${MIN_BLOCK_CONFIDENCE} - nur beobachten`); type = 'observe'; }
    else target = ip;
  }

  const ports = protectedPorts(env);
  const notes = [];
  const lp = detection.details && Array.isArray(detection.details.localPorts) ? detection.details.localPorts : [];
  if (lp.some((p) => p === 80 || p === 443)) notes.push('Verkehr auf Webports: die Website und die Ports 80/443 werden nie gesperrt.');
  if (lp.some((p) => ports.includes(p) && p !== 80 && p !== 443)) notes.push('Verkehr auf einem Management-/Mail-Port: dieser Port wird nie gesperrt.');
  if (type === 'block_ip') notes.push('Sperrt nur diese eine IP. Hinter einer IP koennen mehrere Nutzer stehen (NAT, Proxy, CDN).');

  return validate({
    type,
    actionKind: type === 'block_ip' ? 'block_ip' : null,
    target,
    auto: false,
    requiresApproval: type === 'block_ip',
    executable: false,
    couldTakeWebsiteOffline: false,
    managementProtected: true,
    protectedPorts: ports,
    suggestedTtlSeconds: type === 'block_ip' ? SUGGESTED_TTL_SECONDS : null,
    text: TEXT[type],
    downgrades,
    notes,
    rollback: scenario ? scenario.rollback : null,
    stage: 'Empfehlung (Etappe 1). Ausfuehrung erst ab Etappe 4 ueber das Aktions-Framework mit manueller Freigabe.',
  });
}

/**
 * Harte Invarianten. Verletzt eine Empfehlung sie, wird sie auf "observe"
 * reduziert (fail-safe) - sie wird nie "durchgelassen".
 */
function validate(rec) {
  const safe = {
    type: 'observe', actionKind: null, target: null, auto: false, requiresApproval: false, executable: false,
    couldTakeWebsiteOffline: false, managementProtected: true, protectedPorts: rec && rec.protectedPorts ? rec.protectedPorts : [],
    suggestedTtlSeconds: null, text: TEXT.observe, downgrades: [...((rec && rec.downgrades) || []), 'Invariante verletzt - auf "observe" reduziert'],
    notes: [], rollback: rec ? rec.rollback : null, stage: rec ? rec.stage : null,
  };
  if (!rec || typeof rec !== 'object') return safe;
  const bad =
    rec.auto !== false ||
    rec.executable !== false ||
    !ALLOWED_TYPES.includes(rec.type) ||
    (rec.actionKind !== null && rec.actionKind !== 'block_ip') ||
    (rec.actionKind === 'block_ip' && (rec.type !== 'block_ip' || !rec.target || rec.requiresApproval !== true)) ||
    rec.couldTakeWebsiteOffline !== false ||
    'port' in rec || 'ports' in rec || 'command' in rec || 'shell' in rec;
  return bad ? safe : rec;
}

module.exports = { recommend, validate, protectedPorts, ALLOWED_TYPES, MIN_BLOCK_CONFIDENCE, MAIL_PORTS, DNS_PORTS };
