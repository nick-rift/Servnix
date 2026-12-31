'use strict';

/**
 * sentinel/scenarios.js - der Detection-Scenario-Katalog des Servnix Sentinel.
 *
 * Jedes Scenario enthaelt ALLE Pflichtfelder:
 *   id, name, description, affectedService, evidenceSource, threshold,
 *   windowSec, baseConfidence, severity, status (wird pro Lauf ehrlich
 *   ermittelt), cooldownSec, dedup, allowedResponse, rollback
 * und eine REINE Auswertefunktion evaluate(input, params) -> findings.
 *
 * Schwellen fallen auf die bestehenden Guard-/Shield-/Dashboard-Werte zurueck,
 * damit Sentinel und Guard nie widerspruechlich wirken. Alles per .env aenderbar.
 *
 * Ein Scenario ERKENNT nur. Es fuehrt nie etwas aus. "allowedResponse" listet,
 * welche Empfehlung hoechstens erzeugt werden darf - der Sicherheitsfilter
 * (safety.js) kann sie weiter einschraenken, nie erweitern.
 */

const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;
const STANDARD_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']);
const EXPLOIT_TAGS = new Set(['sqli', 'xss', 'traversal']);

/* ----------------------------------------------------------------- Helpers */

function envNum(env, names, fallback) {
  for (const n of names) {
    const v = Number(env && env[n]);
    if (Number.isFinite(v) && v > 0) return v;
  }
  return fallback;
}

function windowed(events, kinds, windowSec, now) {
  const from = now - windowSec * 1000;
  return events.filter((e) => kinds.includes(e.kind) && e.at >= from && e.at <= now + FUTURE_TOLERANCE_MS);
}

function groupBy(list, keyFn) {
  const m = new Map();
  for (const x of list) {
    const k = keyFn(x);
    if (k == null) continue;
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(x);
  }
  return m;
}

function span(list) {
  let first = Infinity;
  let last = -Infinity;
  for (const e of list) { if (e.at < first) first = e.at; if (e.at > last) last = e.at; }
  return { firstAt: Number.isFinite(first) ? first : null, lastAt: Number.isFinite(last) ? last : null };
}

/** Bis zu n juengste Beweiszeilen (bereits bereinigt/geschwaerzt). */
function evidenceOf(list, n = 5) {
  return [...list].sort((a, b) => b.at - a.at).slice(0, n).map((e) => ({ at: new Date(e.at).toISOString(), source: e.source, line: e.raw }));
}

function ipFinding(ip, list, count, details = {}) {
  return { entityType: 'sourceIp', entityKey: ip, count, ...span(list), evidence: evidenceOf(list), details };
}

/* ---------------------------------------------------- Status-Bestimmung */

function statusFromSources(ids, sources) {
  for (const id of ids) {
    const s = sources[id];
    if (!s) return { status: 'unavailable', reason: `Quelle ${id} wurde nicht gelesen` };
    if (s.status !== 'available') return { status: s.status, reason: s.reason || `Quelle ${id}: ${s.status}` };
  }
  return { status: 'active', reason: null };
}

function driftStatus(categories) {
  return (sources) => {
    const base = statusFromSources(['drift'], sources);
    if (base.status !== 'active') return base;
    const cats = (sources.drift.snapshot && sources.drift.snapshot.categories) || {};
    const have = categories.filter((c) => cats[c] && cats[c].baseline);
    if (!have.length) return { status: 'not_configured', reason: `Keine Baseline fuer ${categories.join('/')} erfasst` };
    return { status: 'active', reason: null, note: have.length < categories.length ? `Baseline nur fuer ${have.join(', ')}` : null };
  };
}

/* --------------------------------------------------------------- Katalog */

const SCENARIOS = [
  {
    id: 'SN-SSH-001',
    name: 'SSH brute force',
    description: 'Viele fehlgeschlagene SSH-Logins derselben Quell-IP im Zeitfenster. Harte Fehlversuche zaehlen einzeln, weiche Indizien (invalid user, Verbindungsabbruch waehrend der Anmeldung) nur einmal je Verbindung - identisch zur Guard-Logik.',
    affectedService: 'ssh',
    evidenceSource: ['sshd'],
    threshold: { default: 8, env: ['SENTINEL_SSH_MAX_FAILURES', 'GUARD_SSH_MAX_FAILURES'], unit: 'Fehlversuche je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_SSH_WINDOW_MINUTES', 'GUARD_SSH_WINDOW_MINUTES'] },
    baseConfidence: 0.8, severity: 'high', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ueber das Aktions-Framework ist zeitlich begrenzt (TTL) und jederzeit per Rollback aufhebbar.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['ssh-auth-failure', 'ssh-invalid-user'], p.windowSec, now).filter((e) => e.sourceIp);
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        const sessions = groupBy(evs, (e) => `${e.attrs.port == null ? 'np' : e.attrs.port}`);
        let count = 0;
        for (const s of sessions.values()) {
          const hard = s.filter((e) => (e.attrs.tags || []).includes('hard')).length;
          count += hard > 0 ? hard : 1;
        }
        const users = [...new Set(evs.map((e) => e.user).filter(Boolean))].slice(0, 10);
        if (count >= p.threshold) out.push(ipFinding(ip, evs, count, { distinctUsers: users.length, users }));
      }
      return out;
    },
  },
  {
    id: 'SN-DASH-001',
    name: 'Failed dashboard logins',
    description: 'Wiederholt fehlgeschlagene Anmeldungen am Servnix-Dashboard. Nur im Session-Modus als Audit-Events verfuegbar. Ohne Quell-IP im Audit-Event wird nach Benutzername gruppiert.',
    affectedService: 'dashboard',
    evidenceSource: ['dashboard-auth'],
    threshold: { default: 5, env: ['SENTINEL_DASHBOARD_MAX_FAILURES', 'DASHBOARD_MAX_LOGIN_FAILURES'], unit: 'Fehlversuche je IP bzw. Benutzer' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_DASHBOARD_WINDOW_MINUTES', 'DASHBOARD_LOGIN_WINDOW_MINUTES'] },
    baseConfidence: 0.7, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp|user'], description: 'ein offener Incident je Quell-IP (oder je Benutzername, wenn keine IP bekannt ist)' },
    allowedResponse: ['observe', 'review', 'recommend:block_ip'],
    rollback: 'Keine Systemaenderung durch das Scenario. Der bestehende Login-Bruteforce-Schutz arbeitet unveraendert weiter.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['dashboard-login-failure'], p.windowSec, now);
      const out = [];
      for (const [key, evs] of groupBy(list, (e) => (e.sourceIp ? `ip:${e.sourceIp}` : e.user ? `user:${e.user}` : 'user:?'))) {
        if (evs.length < p.threshold) continue;
        const isIp = key.startsWith('ip:');
        out.push({ entityType: isIp ? 'sourceIp' : 'user', entityKey: key.slice(key.indexOf(':') + 1), count: evs.length, ...span(evs), evidence: evidenceOf(evs), details: {} });
      }
      return out;
    },
  },
  {
    id: 'SN-SCAN-001',
    name: 'Port scan',
    description: 'Eine Quell-IP fragt im Zeitfenster viele verschiedene, nicht freigegebene Ports an (aus dem Log der Servnix-Firewall).',
    affectedService: 'firewall',
    evidenceSource: ['kernel-scan'],
    threshold: { default: 15, env: ['SENTINEL_PORTSCAN_MAX_PORTS', 'GUARD_PORTSCAN_MAX_PORTS'], unit: 'verschiedene Zielports je IP' },
    window: { defaultSec: 300, envMinutes: ['SENTINEL_PORTSCAN_WINDOW_MINUTES', 'GUARD_PORTSCAN_WINDOW_MINUTES'] },
    baseConfidence: 0.75, severity: 'medium', maxSeverity: 'high', cooldownSec: 3600,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar. Die Firewall-Regeln selbst werden nicht veraendert.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['scan-attempt'], p.windowSec, now).filter((e) => e.sourceIp && e.attrs.dstPort != null);
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        const ports = [...new Set(evs.map((e) => e.attrs.dstPort))].sort((a, b) => a - b);
        if (ports.length >= p.threshold) out.push(ipFinding(ip, evs, ports.length, { ports: ports.slice(0, 50), attempts: evs.length }));
      }
      return out;
    },
  },
  {
    id: 'SN-SCAN-002',
    name: 'Unusual number of target ports',
    description: 'Eine Quell-IP probiert mehr verschiedene Ports als ueblich, bleibt aber unter der Portscan-Schwelle. Fruehwarnung mit niedriger Konfidenz - nur beobachten.',
    affectedService: 'firewall',
    evidenceSource: ['kernel-scan'],
    threshold: { default: 6, env: ['SENTINEL_TARGET_PORTS_MAX'], unit: 'verschiedene Zielports je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_TARGET_PORTS_WINDOW_MINUTES'] },
    baseConfidence: 0.5, severity: 'low', maxSeverity: 'medium', cooldownSec: 3600,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP; IPs, die bereits SN-SCAN-001 ausloesen, werden hier nicht doppelt gemeldet' },
    allowedResponse: ['observe'],
    rollback: 'Keine Aktion vorgesehen - nur Beobachtung.',
    implementation: 'implemented',
    evaluate({ events, now, env }, p) {
      const scan = SCENARIOS.find((s) => s.id === 'SN-SCAN-001');
      const sp = resolveParams(scan, env);
      const list = windowed(events, ['scan-attempt'], p.windowSec, now).filter((e) => e.sourceIp && e.attrs.dstPort != null);
      const short = windowed(events, ['scan-attempt'], sp.windowSec, now);
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        const ports = new Set(evs.map((e) => e.attrs.dstPort));
        const shortPorts = new Set(short.filter((e) => e.sourceIp === ip).map((e) => e.attrs.dstPort));
        if (ports.size >= p.threshold && shortPorts.size < sp.threshold) {
          out.push(ipFinding(ip, evs, ports.size, { ports: [...ports].sort((a, b) => a - b).slice(0, 50) }));
        }
      }
      return out;
    },
  },
  {
    id: 'SN-WEB-001',
    name: 'Repeated 404 and exploit requests',
    description: 'Viele 404-Antworten und/oder Anfragen mit Exploit-Mustern (SQL-Injection, XSS, Path-Traversal) derselben Quell-IP.',
    affectedService: 'web',
    evidenceSource: ['nginx'],
    threshold: { default: 20, env: ['SENTINEL_WEB_404_MAX'], unit: '404/Exploit-Anfragen je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_WEB_WINDOW_MINUTES'] },
    baseConfidence: 0.65, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar. Die Website selbst wird nie gesperrt.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['http-request'], p.windowSec, now)
        .filter((e) => e.sourceIp && (e.attrs.status === 404 || (e.attrs.tags || []).some((t) => EXPLOIT_TAGS.has(t))));
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        if (evs.length < p.threshold) continue;
        const exploit = evs.filter((e) => (e.attrs.tags || []).some((t) => EXPLOIT_TAGS.has(t))).length;
        out.push(ipFinding(ip, evs, evs.length, { notFound: evs.filter((e) => e.attrs.status === 404).length, exploitPatterns: exploit }));
      }
      return out;
    },
  },
  {
    id: 'SN-WEB-002',
    name: 'Suspicious HTTP methods',
    description: 'Anfragen mit unueblichen oder ungueltigen HTTP-Methoden (z. B. TRACE, TRACK, CONNECT, PROPFIND, DEBUG, Binaer-/TLS-Muell auf dem HTTP-Port).',
    affectedService: 'web',
    evidenceSource: ['nginx'],
    threshold: { default: 3, env: ['SENTINEL_WEB_METHOD_MAX'], unit: 'Anfragen je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_WEB_WINDOW_MINUTES'] },
    baseConfidence: 0.55, severity: 'low', maxSeverity: 'medium', cooldownSec: 3600,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['http-request'], p.windowSec, now).filter((e) => e.sourceIp && e.attrs.method && !STANDARD_METHODS.has(e.attrs.method));
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        if (evs.length >= p.threshold) out.push(ipFinding(ip, evs, evs.length, { methods: [...new Set(evs.map((e) => e.attrs.method))].slice(0, 10) }));
      }
      return out;
    },
  },
  {
    id: 'SN-WEB-003',
    name: 'Unusual user agents',
    description: 'Anfragen mit bekannten Scanner-/Exploit-Tool-User-Agents oder ganz ohne User-Agent. Niedrige Konfidenz: auch legitime Monitoring-Werkzeuge senden manchmal keinen User-Agent.',
    affectedService: 'web',
    evidenceSource: ['nginx'],
    threshold: { default: 5, env: ['SENTINEL_WEB_UA_MAX'], unit: 'Anfragen je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_WEB_WINDOW_MINUTES'] },
    baseConfidence: 0.45, severity: 'low', maxSeverity: 'medium', cooldownSec: 3600,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe'],
    rollback: 'Keine Aktion vorgesehen - nur Beobachtung.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['http-request'], p.windowSec, now).filter((e) => {
        if (!e.sourceIp) return false;
        const ua = e.attrs.userAgent == null ? '' : e.attrs.userAgent.trim();
        return (e.attrs.tags || []).includes('scanner-ua') || ua === '' || ua === '-';
      });
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        if (evs.length < p.threshold) continue;
        const scanner = evs.filter((e) => (e.attrs.tags || []).includes('scanner-ua')).length;
        out.push(ipFinding(ip, evs, evs.length, { scannerUserAgents: scanner, emptyUserAgents: evs.length - scanner }));
      }
      return out;
    },
  },
  {
    id: 'SN-WEB-004',
    name: 'Repeated access to sensitive paths',
    description: 'Wiederholte Zugriffe auf typische Ziele von Angriffs-Werkzeugen (.env, .git, wp-login.php, phpMyAdmin, Backups, SSH-Schluessel, Cloud-Credentials).',
    affectedService: 'web',
    evidenceSource: ['nginx'],
    threshold: { default: 5, env: ['SENTINEL_WEB_SENSITIVE_MAX'], unit: 'Zugriffe je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_WEB_WINDOW_MINUTES'] },
    baseConfidence: 0.7, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar. Die Website selbst wird nie gesperrt.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['http-request'], p.windowSec, now).filter((e) => e.sourceIp && (e.attrs.tags || []).includes('sensitive-path'));
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        if (evs.length < p.threshold) continue;
        const success = evs.filter((e) => e.attrs.status >= 200 && e.attrs.status < 300).length;
        out.push(ipFinding(ip, evs, evs.length, { paths: [...new Set(evs.map((e) => e.attrs.path))].slice(0, 10), successfulResponses: success }));
      }
      return out;
    },
  },
  {
    id: 'SN-AUTH-001',
    name: 'Authentication errors',
    description: 'Wiederholt fehlgeschlagene lokale Authentifizierung ueber PAM (sudo, su, login). Kann auf Rechteausweitungs-Versuche oder ein falsch konfiguriertes Konto hinweisen.',
    affectedService: 'system',
    evidenceSource: ['auth'],
    threshold: { default: 5, env: ['SENTINEL_AUTH_MAX_FAILURES'], unit: 'Fehlversuche je Benutzer' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_AUTH_WINDOW_MINUTES'] },
    baseConfidence: 0.6, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'user'], description: 'ein offener Incident je ausfuehrendem Benutzer' },
    allowedResponse: ['observe', 'review'],
    rollback: 'Keine Aktion vorgesehen - lokale Konten werden nie automatisch gesperrt oder veraendert.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['pam-auth-failure', 'sudo-auth-failure'], p.windowSec, now);
      const out = [];
      for (const [user, evs] of groupBy(list, (e) => e.user || '?')) {
        if (evs.length < p.threshold) continue;
        out.push({ entityType: 'user', entityKey: user, count: evs.length, ...span(evs), evidence: evidenceOf(evs),
          details: { services: [...new Set(evs.map((e) => e.service))], targetUsers: [...new Set(evs.map((e) => e.attrs.targetUser).filter(Boolean))].slice(0, 5) } });
      }
      return out;
    },
  },
  {
    id: 'SN-MAIL-001',
    name: 'Unusual mail server logins',
    description: 'Viele fehlgeschlagene SMTP-AUTH- (Postfix SASL) oder IMAP/POP3-Anmeldungen (Dovecot) derselben Quell-IP.',
    affectedService: 'mail',
    evidenceSource: ['mail'],
    threshold: { default: 10, env: ['SENTINEL_MAIL_MAX_FAILURES'], unit: 'Fehlversuche je IP' },
    window: { defaultSec: 600, envMinutes: ['SENTINEL_MAIL_WINDOW_MINUTES'] },
    baseConfidence: 0.7, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar. Mail-Ports werden nie gesperrt.',
    implementation: 'implemented',
    evaluate({ events, now }, p) {
      const list = windowed(events, ['mail-auth-failure'], p.windowSec, now).filter((e) => e.sourceIp);
      const out = [];
      for (const [ip, evs] of groupBy(list, (e) => e.sourceIp)) {
        const count = evs.reduce((n, e) => n + (e.attrs.weight || 1), 0);
        if (count >= p.threshold) out.push(ipFinding(ip, evs, count, { services: [...new Set(evs.map((e) => e.service))], users: [...new Set(evs.map((e) => e.user).filter(Boolean))].slice(0, 10) }));
      }
      return out;
    },
  },
  {
    id: 'SN-NET-001',
    name: 'SYN_RECV spikes',
    description: 'Ungewoehnlich viele halboffene TCP-Verbindungen (SYN_RECV) in mehreren aufeinanderfolgenden Stichproben - typisch fuer SYN-Floods. Nur Beobachtung: der bestehende Servnix Shield bleibt allein zustaendig.',
    affectedService: 'network',
    evidenceSource: ['connections'],
    threshold: { default: 80, env: ['SENTINEL_SYN_RECV_THRESHOLD', 'SHIELD_SYN_RECV_THRESHOLD'], unit: 'halboffene Verbindungen in 2 Stichproben in Folge' },
    window: { defaultSec: 300, envMinutes: [] },
    baseConfidence: 0.7, severity: 'high', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'host'], description: 'ein offener Incident fuer den Host' },
    allowedResponse: ['observe'],
    rollback: 'Keine Aktion durch den Sentinel. Ein Lockdown wird nie empfohlen.',
    implementation: 'implemented',
    evaluate({ state, now }, p) {
      const hist = ((state && state.synHistory) || []).filter((h) => h.at >= now - p.windowSec * 1000 && h.at <= now);
      if (hist.length < 2) return [];
      const last2 = hist.slice(-2);
      if (!last2.every((h) => h.synRecv >= p.threshold)) return [];
      const peak = Math.max(...hist.map((h) => h.synRecv));
      return [{ entityType: 'host', entityKey: 'host', count: last2[1].synRecv, firstAt: last2[0].at, lastAt: last2[1].at,
        evidence: last2.map((h) => ({ at: new Date(h.at).toISOString(), source: 'connections', line: `SYN_RECV=${h.synRecv} total=${h.total}` })),
        details: { samples: hist.map((h) => h.synRecv), peak } }];
    },
  },
  {
    id: 'SN-NET-002',
    name: 'Too many connections from one source',
    description: 'Eine einzelne Quell-IP haelt sehr viele gleichzeitige Verbindungen. Bei Webports wird NIE eine Port-/Website-Sperre empfohlen - hoechstens beobachten bzw. eine Einzel-IP mit Freigabe pruefen.',
    affectedService: 'network',
    evidenceSource: ['connections'],
    threshold: { default: 100, env: ['SENTINEL_CONN_PER_SOURCE_MAX'], unit: 'gleichzeitige Verbindungen je IP' },
    window: { defaultSec: 300, envMinutes: [] },
    baseConfidence: 0.6, severity: 'medium', maxSeverity: 'high', cooldownSec: 1800,
    dedup: { key: ['scenarioId', 'sourceIp'], description: 'ein offener Incident je Quell-IP' },
    allowedResponse: ['observe', 'recommend:block_ip'],
    rollback: 'Eine IP-Sperre ist zeitlich begrenzt und per Rollback aufhebbar. Ports und Website werden nie gesperrt.',
    implementation: 'implemented',
    evaluate({ snapshots, now }, p) {
      const snap = snapshots.connections;
      if (!snap) return [];
      const out = [];
      for (const t of snap.talkers || []) {
        if (!t || !t.ip || !(t.count >= p.threshold)) continue;
        out.push({ entityType: 'sourceIp', entityKey: t.ip, count: t.count, firstAt: snap.at || now, lastAt: snap.at || now,
          evidence: [{ at: new Date(snap.at || now).toISOString(), source: 'connections', line: `ESTABLISHED=${t.count} lokale Ports=${(t.ports || []).join(',')}` }],
          details: { localPorts: (t.ports || []).slice(0, 4), note: 'Nur die 10 aktivsten Quellen werden erfasst (ss-Stichprobe).' } });
      }
      return out;
    },
  },
  {
    id: 'SN-NET-003',
    name: 'Unusual egress connections',
    description: 'Ausgehende Verbindungen zu Zielen, die in der erfassten Baseline nicht vorkamen. Ohne Baseline nicht bewertbar. Stichprobe im Drift-Takt (Standard 10 min) - sehr kurze Verbindungen koennen fehlen.',
    affectedService: 'network',
    evidenceSource: ['drift'],
    threshold: { default: 1, env: [], unit: 'neue Ziele je IP' },
    window: { defaultSec: 600, envMinutes: [] },
    baseConfidence: 0.5, severity: 'medium', maxSeverity: 'high', cooldownSec: 7200,
    dedup: { key: ['scenarioId', 'destinationIp'], description: 'ein offener Incident je Ziel-IP' },
    allowedResponse: ['observe', 'review'],
    rollback: 'Keine Aktion vorgesehen. Ist die Verbindung gewollt, Baseline neu erfassen.',
    implementation: 'implemented',
    statusFor: driftStatus(['egress']),
    evaluate({ snapshots, now }) {
      const cat = snapshots.drift && snapshots.drift.categories && snapshots.drift.categories.egress;
      if (!cat || !cat.baseline) return [];
      const at = snapshots.drift.at || now;
      const byIp = groupBy(cat.added || [], (d) => (d && d.ip ? String(d.ip) : null));
      const out = [];
      for (const [ip, dests] of byIp) {
        out.push({ entityType: 'destinationIp', entityKey: ip, count: dests.length, firstAt: at, lastAt: at,
          evidence: dests.slice(0, 5).map((d) => ({ at: new Date(at).toISOString(), source: 'drift', line: `neues Egress-Ziel ${d.ip}:${d.port}` })),
          details: { ports: dests.map((d) => d.port).slice(0, 20), baselineCapturedAt: cat.capturedAt || null } });
      }
      return out;
    },
  },
  {
    id: 'SN-WEB-005',
    name: 'Failed TLS or web checks',
    description: 'HTTP- oder TLS-Pruefung gegen das konfigurierte (echte, nicht-lokale) Pruefziel schlaegt in zwei aufeinanderfolgenden Pruefungen fehl.',
    affectedService: 'web',
    evidenceSource: ['webchecks'],
    threshold: { default: 2, env: ['SENTINEL_WEBCHECK_FAILURES'], unit: 'Fehlschlaege in Folge' },
    window: { defaultSec: 3600, envMinutes: [] },
    baseConfidence: 0.85, severity: 'medium', maxSeverity: 'high', cooldownSec: 3600, strengthMode: 'measured',
    dedup: { key: ['scenarioId', 'target'], description: 'ein offener Incident je Pruefziel' },
    allowedResponse: ['observe', 'check_service'],
    rollback: 'Keine Aktion vorgesehen - der Dienst wird nie automatisch neu gestartet.',
    implementation: 'implemented',
    evaluate({ snapshots }, p) {
      const snap = snapshots.webchecks;
      if (!snap || !Array.isArray(snap.history)) return [];
      const need = Math.max(1, Math.round(p.threshold));
      const recent = snap.history.slice(-need);
      if (recent.length < need) return [];
      const failed = (h) => h.http === 'critical' || h.tls === 'critical';
      if (!recent.every(failed)) return [];
      let host = 'target';
      try { host = new URL(snap.url).host; } catch { /* egal */ }
      return [{ entityType: 'target', entityKey: host, count: recent.length, firstAt: recent[0].at, lastAt: recent[recent.length - 1].at,
        evidence: recent.map((h) => ({ at: new Date(h.at).toISOString(), source: 'webchecks', line: `http=${h.http}${h.httpError ? ` (${h.httpError})` : ''} tls=${h.tls}${h.tlsError ? ` (${h.tlsError})` : ''}` })),
        details: { url: snap.url } }];
    },
  },
  {
    id: 'SN-CFG-001',
    name: 'Suspicious configuration changes',
    description: 'Abweichungen von der erfassten Baseline bei Benutzern, SSH-Schluesseln, Diensten oder offenen Ports. Kann eine gewollte Admin-Aenderung sein - deshalb nur Pruefung, nie Aktion.',
    affectedService: 'system',
    evidenceSource: ['drift'],
    threshold: { default: 1, env: [], unit: 'Abweichungen je Kategorie' },
    window: { defaultSec: 600, envMinutes: [] },
    baseConfidence: 0.6, severity: 'medium', maxSeverity: 'high', cooldownSec: 7200,
    dedup: { key: ['scenarioId', 'category'], description: 'ein offener Incident je Baseline-Kategorie' },
    allowedResponse: ['observe', 'review'],
    rollback: 'Keine Aktion vorgesehen. Ist die Aenderung gewollt, Baseline neu erfassen.',
    implementation: 'partial',
    plannedParts: ['Hash-Ueberwachung ausgewaehlter Konfigurationsdateien (sshd_config, nftables, nginx)'],
    statusFor: driftStatus(['users', 'sshKeys', 'services', 'ports']),
    evaluate({ snapshots, now }) {
      const cats = (snapshots.drift && snapshots.drift.categories) || {};
      const at = (snapshots.drift && snapshots.drift.at) || now;
      const label = (cat, item) => {
        if (cat === 'users') return `Benutzer ${item.name} (uid ${item.uid})`;
        if (cat === 'sshKeys') return `SSH-Key ${item.user}:${item.fp} (${item.type || '?'})`;
        if (cat === 'services') return `Dienst ${typeof item === 'string' ? item : JSON.stringify(item)}`;
        if (cat === 'ports') return `Port ${item.proto}/${item.port} (${item.bind})`;
        return JSON.stringify(item);
      };
      const out = [];
      for (const cat of ['users', 'sshKeys', 'services', 'ports']) {
        const c = cats[cat];
        if (!c || !c.baseline) continue;
        const added = c.added || [];
        const removed = c.removed || [];
        const n = added.length + removed.length;
        if (!n) continue;
        const severityHint = cat === 'users' || cat === 'sshKeys' ? 'high' : 'medium';
        out.push({ entityType: 'category', entityKey: cat, count: n, firstAt: at, lastAt: at,
          evidence: [...added.map((i) => `+ ${label(cat, i)}`), ...removed.map((i) => `- ${label(cat, i)}`)].slice(0, 10)
            .map((line) => ({ at: new Date(at).toISOString(), source: 'drift', line })),
          details: { added: added.length, removed: removed.length, baselineCapturedAt: c.capturedAt || null }, severityHint });
      }
      return out;
    },
  },
  {
    id: 'SN-SVC-001',
    name: 'Outdated or failed services',
    description: 'systemd meldet fehlgeschlagene Units. (Pruefung auf veraltete Pakete folgt in einer spaeteren Etappe.)',
    affectedService: 'system',
    evidenceSource: ['failed-units'],
    threshold: { default: 1, env: [], unit: 'fehlgeschlagene Units' },
    window: { defaultSec: 600, envMinutes: [] },
    baseConfidence: 0.9, severity: 'medium', maxSeverity: 'medium', cooldownSec: 3600, strengthMode: 'measured',
    dedup: { key: ['scenarioId', 'unit'], description: 'ein offener Incident je Unit' },
    allowedResponse: ['observe', 'check_service'],
    rollback: 'Keine Aktion vorgesehen - Dienste werden nie automatisch gestoppt oder neu gestartet.',
    implementation: 'partial',
    plannedParts: ['Erkennung veralteter Pakete/Dienste (Sicherheitsupdates ausstehend)'],
    evaluate({ snapshots, now }) {
      const snap = snapshots['failed-units'];
      if (!snap) return [];
      const at = snap.at || now;
      return (snap.units || []).map((u) => ({ entityType: 'unit', entityKey: u, count: 1, firstAt: at, lastAt: at,
        evidence: [{ at: new Date(at).toISOString(), source: 'failed-units', line: `${u}: failed` }], details: {} }));
    },
  },
];

/* --------------------------------------------------------- Parameter/Status */

/** Aufgeloeste Schwelle + Zeitfenster eines Scenarios (aus .env oder Standard). */
function resolveParams(scenario, env = {}) {
  const threshold = envNum(env, scenario.threshold.env || [], scenario.threshold.default);
  const minutes = envNum(env, (scenario.window && scenario.window.envMinutes) || [], 0);
  const windowSec = minutes > 0 ? Math.round(minutes * 60) : scenario.window.defaultSec;
  return { threshold, windowSec };
}

/** Ehrlicher Laufzeitstatus eines Scenarios aus dem Zustand seiner Quellen. */
function statusOf(scenario, sources) {
  return scenario.statusFor ? scenario.statusFor(sources) : statusFromSources(scenario.evidenceSource, sources);
}

/** Oeffentliche Darstellung (ohne Funktionen) fuer API/Doku. */
function describe(scenario, env = {}, runtime = null) {
  const p = resolveParams(scenario, env);
  return {
    id: scenario.id,
    name: scenario.name,
    description: scenario.description,
    affectedService: scenario.affectedService,
    evidenceSource: scenario.evidenceSource,
    threshold: { value: p.threshold, default: scenario.threshold.default, unit: scenario.threshold.unit, env: scenario.threshold.env },
    windowSec: p.windowSec,
    baseConfidence: scenario.baseConfidence,
    severity: scenario.severity,
    maxSeverity: scenario.maxSeverity,
    status: runtime ? runtime.status : 'unknown',
    statusReason: runtime ? runtime.reason : 'Noch kein Sentinel-Lauf',
    cooldownSec: scenario.cooldownSec,
    dedup: scenario.dedup,
    allowedResponse: scenario.allowedResponse,
    rollback: scenario.rollback,
    implementation: scenario.implementation,
    plannedParts: scenario.plannedParts || [],
  };
}

function byId(id) {
  return SCENARIOS.find((s) => s.id === id) || null;
}

module.exports = { SCENARIOS, resolveParams, statusOf, describe, byId, STANDARD_METHODS };
