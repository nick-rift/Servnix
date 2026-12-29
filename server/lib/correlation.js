'use strict';

/**
 * correlation.js - Incident-Korrelation (Stufe 3).
 *
 * Ein EINZELNES Ereignis loest nie allein eine gefaehrliche Aktion aus. Erst
 * wenn mehrere unterschiedliche Signale derselben Entitaet innerhalb eines
 * Zeitfensters zusammenkommen, entsteht ein Incident. Jeder Incident zeigt die
 * verwendeten Ereignisse und die exakte Konfidenz-Berechnung.
 *
 * correlate() ist rein (keine DB, gut testbar). run() liest Ereignisse aus dem
 * Store, legt Incidents an bzw. aktualisiert sie (Deduplizierung je Regel+
 * Entitaet), schreibt manipulationssichere Audit-Events und schlaegt - nur bei
 * ausreichender Konfidenz und ueber das bestehende Aktions-Framework (modus-
 * gated) - eine sichere Massnahme vor.
 */

const crypto = require('crypto');

// Signal-Gewichte (0..1) - transparent, keine Magie.
const W = {
  'ssh-bruteforce': 0.5, portscan: 0.4, 'web-exploit': 0.5, 'new-php-file': 0.4,
  'php-spawned-shell': 0.7, 'unknown-egress': 0.5, 'new-root-user': 0.7, 'new-ssh-key': 0.5,
  'privileged-container': 0.5, 'unusual-egress': 0.5, 'firewall-tampered': 0.8, 'guard-stopped': 0.6,
  'unusual-file-change': 0.4, 'new-open-port': 0.4,
};

/**
 * Regeln: signals = geforderte Ereignistypen (ALLE muessen fuer dieselbe
 * Entitaet im Fenster vorkommen). entity = Verknuepfungsfeld. windowSec =
 * Zeitfenster. severity = Schweregrad. autoActionKind = optionale sichere
 * Massnahme (nur ueber das Aktions-Framework, modus-gated).
 */
const RULES = [
  { key: 'bruteforce_scan', signals: ['ssh-bruteforce', 'portscan'], entity: 'sourceIp', windowSec: 600, severity: 'high', autoActionKind: 'block_ip', title: 'SSH-Bruteforce + Portscan derselben IP' },
  { key: 'exploit_newphp', signals: ['web-exploit', 'new-php-file'], entity: 'service', windowSec: 900, severity: 'high', title: 'Web-Exploit-Versuch + neue PHP-Datei' },
  { key: 'newphp_shell', signals: ['new-php-file', 'php-spawned-shell'], entity: 'service', windowSec: 900, severity: 'critical', title: 'Neue PHP-Datei + PHP-Prozess startet Shell' },
  { key: 'php_egress', signals: ['php-spawned-shell', 'unknown-egress'], entity: 'global', windowSec: 600, severity: 'critical', title: 'PHP-Prozess + unbekannte ausgehende Verbindung' },
  { key: 'rootuser_sshkey', signals: ['new-root-user', 'new-ssh-key'], entity: 'global', windowSec: 1800, severity: 'critical', title: 'Neuer Root-Benutzer + neuer SSH-Key' },
  { key: 'privcontainer_egress', signals: ['privileged-container', 'unusual-egress'], entity: 'container', windowSec: 900, severity: 'high', title: 'Privilegierter Container + ungewöhnliche Verbindung' },
  { key: 'fw_guard', signals: ['firewall-tampered', 'guard-stopped'], entity: 'global', windowSec: 600, severity: 'critical', title: 'Firewall-Manipulation + gestoppter Guard' },
  { key: 'filechange_port', signals: ['unusual-file-change', 'new-open-port'], entity: 'global', windowSec: 900, severity: 'high', title: 'Ungewöhnliche Dateiänderung + neuer offener Port' },
];

const MAX_WINDOW = Math.max(...RULES.map((r) => r.windowSec));
const AUTO_CONFIDENCE_THRESHOLD = 0.8;

function entityValue(e, field) {
  if (field === 'sourceIp') return e.sourceIp || null;
  if (field === 'service') return e.affectedService || null;
  if (field === 'process') return e.affectedProcess || null;
  if (field === 'container') return e.container || e.affectedService || null;
  return 'host'; // global
}

function evidenceText(e) {
  return (Array.isArray(e.evidence) ? e.evidence.join('; ') : e.evidence || '') || e.type || '';
}

/** Dedup-Signatur eines Ereignisses: identische Ereignisse zaehlen nur einmal. */
function sig(e) {
  return `${e.type}|${e.sourceIp || ''}|${e.affectedService || ''}|${evidenceText(e)}`;
}

/**
 * Rein: korreliert eine Ereignisliste zu Incident-Entwuerfen.
 * events: [{eventId,type,timestamp,sourceIp,affectedService,affectedProcess,container,evidence}]
 */
function correlate(events, nowMs = Date.now()) {
  const drafts = [];
  for (const rule of RULES) {
    const cutoff = nowMs - rule.windowSec * 1000;
    // Relevante, deduplizierte Ereignisse im Fenster.
    const seen = new Set();
    const relevant = [];
    for (const e of events) {
      if (!rule.signals.includes(e.type)) continue;
      const ts = Date.parse(e.timestamp);
      if (!Number.isFinite(ts) || ts < cutoff || ts > nowMs) continue;
      const s = sig(e);
      if (seen.has(s)) continue; // Deduplizierung identischer Ereignisse
      seen.add(s);
      relevant.push(e);
    }
    // Nach Entitaet gruppieren.
    const groups = new Map();
    for (const e of relevant) {
      const ev = entityValue(e, rule.entity);
      if (ev == null) continue;
      if (!groups.has(ev)) groups.set(ev, []);
      groups.get(ev).push(e);
    }
    for (const [entityKey, group] of groups) {
      // Alle geforderten Signale muessen vorhanden sein (mind. 2 -> nie Einzelereignis).
      const present = new Set(group.map((e) => e.type));
      if (!rule.signals.every((s) => present.has(s))) continue;
      // Konfidenz transparent berechnen: pro Signal genau ein (erstes) Ereignis.
      const breakdown = [];
      const usedEvents = [];
      let raw = 0;
      for (const signal of rule.signals) {
        const ev = group.find((e) => e.type === signal);
        const weight = W[signal] || 0.3;
        breakdown.push({ signal, weight, eventId: ev.eventId });
        usedEvents.push(ev);
        raw += weight;
      }
      const confidence = Math.min(1, Number(raw.toFixed(3)));
      const times = usedEvents.map((e) => Date.parse(e.timestamp)).sort((a, b) => a - b);
      const reasoning =
        `${rule.title}: Signale [${rule.signals.join(' + ')}] fuer Entitaet "${entityKey}" ` +
        `innerhalb ${rule.windowSec}s. Konfidenz = ${breakdown.map((b) => b.weight).join(' + ')} = ${confidence}.`;
      drafts.push({
        ruleKey: rule.key,
        entityType: rule.entity,
        entityKey: String(entityKey),
        severity: rule.severity,
        confidence,
        windowStart: new Date(times[0]).toISOString(),
        windowEnd: new Date(times[times.length - 1]).toISOString(),
        eventIds: usedEvents.map((e) => e.eventId),
        evidence: usedEvents.map((e) => ({ type: e.type, at: e.timestamp, detail: evidenceText(e) })),
        confidenceBreakdown: breakdown,
        reasoning,
        autoActionKind: rule.autoActionKind || null,
      });
    }
  }
  return drafts;
}

/**
 * Persistiert Incidents aus den aktuellen Ereignissen. Dedup je Regel+Entitaet:
 * bestehender offener Incident wird aktualisiert statt dupliziert.
 */
async function run({ lookbackSec = MAX_WINDOW, now = Date.now(), lib = {} } = {}) {
  const db = lib.db || require('./db');
  const events = lib.events || require('./events');
  const actions = lib.actions || require('./actions');
  const protectionMode = lib.protectionMode || require('./protectionMode');

  const recent = events.list(2000).filter((e) => {
    const ts = Date.parse(e.timestamp);
    return Number.isFinite(ts) && ts >= now - lookbackSec * 1000;
  });

  const drafts = correlate(recent, now);
  const out = [];
  for (const d of drafts) {
    const existing = db.get().findOpenIncident(d.ruleKey, d.entityKey);
    const incidentId = existing ? existing.incidentId : crypto.randomUUID();
    const createdAt = existing ? existing.createdAt : new Date(now).toISOString();
    const mergedEventIds = [...new Set([...(existing ? existing.eventIds : []), ...d.eventIds])];
    const inc = {
      incidentId, ruleKey: d.ruleKey, entityType: d.entityType, entityKey: d.entityKey,
      createdAt, updatedAt: new Date(now).toISOString(), windowStart: d.windowStart, windowEnd: d.windowEnd,
      severity: d.severity, confidence: d.confidence, status: existing ? existing.status : 'open',
      eventIds: mergedEventIds, evidence: d.evidence, reasoning: d.reasoning, confidenceBreakdown: d.confidenceBreakdown,
    };
    db.get().upsertIncident(inc);
    // Manipulationssicheres Audit-Event (Hash-Chain in events.js).
    events.record({
      source: 'correlation', type: existing ? `incident-updated:${d.ruleKey}` : `incident-opened:${d.ruleKey}`,
      severity: d.severity, confidence: d.confidence, sourceIp: d.entityType === 'sourceIp' ? d.entityKey : null,
      evidence: [d.reasoning], recommendedActions: d.autoActionKind ? [d.autoActionKind] : [],
    });

    // Sichere Massnahme nur bei hoher Konfidenz und NUR ueber das Aktions-
    // Framework (modus-gated). Einzelereignisse erreichen das nie (>=2 Signale).
    let action = null;
    if (d.autoActionKind && d.confidence >= AUTO_CONFIDENCE_THRESHOLD) {
      const params = d.entityType === 'sourceIp' ? { ip: d.entityKey } : {};
      action = await actions.apply(d.autoActionKind, params, {
        manual: false, source: 'correlation', reason: d.reasoning,
        evidence: d.eventIds, confidence: d.confidence, ttlSeconds: 3600,
      });
    }
    out.push({ incidentId, ruleKey: d.ruleKey, confidence: d.confidence, mode: protectionMode.current(), action });
  }
  return { incidents: out.length, details: out };
}

module.exports = { correlate, run, RULES, W, AUTO_CONFIDENCE_THRESHOLD, MAX_WINDOW };
