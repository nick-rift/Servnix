'use strict';

/**
 * actions.js - Aktions-Framework der Protection Engine.
 *
 * Jede automatische oder manuelle Schutzmassnahme laeuft hier durch EINEN
 * sicheren Ablauf:
 *   1. preview()  - Dry-Run: beschreibt die Aenderung, aendert NICHTS.
 *   2. apply()    - prueft Allowlist/Modus, sichert den Vorzustand (Backup),
 *                   fuehrt aus, schreibt Audit-Event + Aktionssatz (mit
 *                   Ablaufzeit), gibt eine actionId zurueck.
 *   3. rollback() - stellt ueber das Backup den Vorzustand wieder her.
 *
 * Grundsatz: NIE blind den ganzen Server aendern. Jede Aktion ist zielgerichtet,
 * begruendet (reason), belegt (evidence), hat Konfidenz, Ablaufzeit und Rollback.
 * Aktionen, die Root/privilegierte Eingriffe brauchen (Prozess stoppen, Container
 * isolieren, SSH-Key deaktivieren, Datei-Quarantaene), sind als requiresHelper
 * markiert und werden NICHT vorgetaeuscht - sie liefern eine echte Vorschau und
 * melden ehrlich, dass der privilegierte Helper (spaetere Stufe) noetig ist.
 */

const crypto = require('crypto');
const db = require('./db');
const events = require('./events');
const protectionMode = require('./protectionMode');
const blocklist = require('./blocklist');
const settings = require('./settings');
const healthcheck = require('./healthcheck');
const allowlist = require('./allowlist');
const protectedTargets = require('./protectedTargets');

const DEFAULT_TTL_SECONDS = 3600;

function parseTtl(ttlSeconds) {
  const n = Number(ttlSeconds);
  if (!Number.isFinite(n) || n <= 0) return null; // null = dauerhaft
  return Math.min(n, 30 * 24 * 3600);
}

/* =========================================================================
   Aktionsarten. risk: 'safe' (reversibel, zielgerichtet) | 'intrusive'.
   Jede hat preview(params) und - wenn selbst ausfuehrbar - run/undo.
   ========================================================================= */
const KINDS = {
  block_ip: {
    risk: 'safe',
    requiresHelper: false,
    label: 'IP temporär sperren',
    async preview(p) {
      return { kind: 'block_ip', target: p.ip, effect: `IP ${p.ip} wird gesperrt (App + nftables)`, reversible: true };
    },
    // Pre-Apply-Guard: niemals eine Allowlist-/Management-/Admin-/LAN-/Proxy-/
    // Server-IP sperren (Selbstaussperr-Schutz, protectedTargets.checkIp).
    guard(p) {
      if (allowlist.isAllowlisted(p.ip)) return { ok: false, reason: `${p.ip} steht auf der Management-Allowlist`, codes: ['allowlist'] };
      if (p.adminIp && p.ip === p.adminIp) return { ok: false, reason: 'Ziel ist die aktuelle Admin-/SSH-IP', codes: ['admin-ip'] };
      const c = protectedTargets.checkIp(p.ip, { adminIps: [p.adminIp, ...(Array.isArray(p.adminIps) ? p.adminIps : [])].filter(Boolean) });
      if (c.protected) return { ok: false, reason: `${p.ip} ist geschuetzt: ${c.reasons.map((r) => protectedTargets.REASON_TEXT[r] || r).join(', ')}`, codes: c.reasons };
      return { ok: true };
    },
    // Backup VOR der Aenderung: war die IP schon gesperrt? (dann nimmt ein
    // Rollback diese fremde Sperre nicht weg)
    snapshot(p) {
      const ip = blocklist.normalizeIp(p.ip);
      const entry = blocklist.listBlocked()[ip] || null;
      return { ip, wasBlocked: Boolean(entry), entry, takenAt: new Date().toISOString() };
    },
    healthchecks(p) {
      return [() => healthcheck.managementIntact({ adminIp: p.adminIp })];
    },
    async run(p) {
      const r = await blocklist.blockIp(p.ip, p.reason || 'Protection Engine', p.source || 'engine');
      return { ok: r.ok || r.alreadyBlocked === true, backup: { ip: p.ip }, detail: r.error || (r.alreadyBlocked ? 'war bereits gesperrt' : 'gesperrt'), raw: r };
    },
    async undo(backup) {
      if (backup && backup.wasBlocked === true) return { ok: true, detail: 'war vor der Aktion bereits gesperrt - Sperre bleibt bestehen' };
      const r = await blocklist.unblockIp(backup.ip);
      return { ok: r.ok, detail: r.error || 'entsperrt' };
    },
  },
  tighten_ratelimit: {
    risk: 'safe',
    requiresHelper: false,
    label: 'Rate-Limit verschärfen',
    async preview(p) {
      const cur = process.env.RATE_LIMIT_MAX_REQUESTS || '120';
      return { kind: 'tighten_ratelimit', effect: `Rate-Limit ${cur} -> ${p.max} Anfragen/Fenster`, reversible: true, note: 'wirkt nach Neustart' };
    },
    async run(p) {
      const prev = process.env.RATE_LIMIT_MAX_REQUESTS || '120';
      const res = settings.update({ RATE_LIMIT_MAX_REQUESTS: String(p.max) });
      return { ok: res.ok, backup: { RATE_LIMIT_MAX_REQUESTS: prev }, detail: res.ok ? `auf ${p.max} gesetzt` : (res.errors || []).join('; ') };
    },
    async undo(backup) {
      const res = settings.update({ RATE_LIMIT_MAX_REQUESTS: backup.RATE_LIMIT_MAX_REQUESTS });
      return { ok: res.ok, detail: `zurueck auf ${backup.RATE_LIMIT_MAX_REQUESTS}` };
    },
  },
  emergency_lockdown: {
    risk: 'intrusive',
    requiresHelper: false,
    label: 'Notfall-Lockdown (Shield)',
    async preview() {
      const shield = require('./shield');
      return { kind: 'emergency_lockdown', effect: 'Alles ausser Management-Allowlist blockieren', reversible: true, allowlist: shield.allowlist() };
    },
    // Lockdown ohne Allowlist wuerde den Admin aussperren -> harter Guard.
    guard() {
      return allowlist.guardList().length > 0
        ? { ok: true }
        : { ok: false, reason: 'Management-Allowlist ist leer - Lockdown wuerde dich aussperren' };
    },
    healthchecks(p) {
      return [() => healthcheck.managementIntact({ adminIp: p.adminIp, requireAllowlist: true })];
    },
    async run(p) {
      const shield = require('./shield');
      const r = await shield.engage(p.reason || 'Protection Engine', p.source || 'engine');
      return { ok: r.ok, backup: { wasActive: false }, detail: r.stderr || 'Lockdown aktiv' };
    },
    async undo() {
      const shield = require('./shield');
      const r = await shield.disengage('engine');
      return { ok: r.ok, detail: 'Lockdown aufgehoben' };
    },
  },
  // Privilegierte Aktionen: echte Vorschau, aber Ausfuehrung erst mit Helper
  // (spaetere Stufe). Werden NICHT vorgetaeuscht.
  stop_process: { risk: 'intrusive', requiresHelper: true, label: 'Prozess stoppen',
    async preview(p) { return { kind: 'stop_process', target: p.pid, effect: `Prozess ${p.pid} (${p.name || '?'}) wird beendet`, reversible: false, warning: 'nicht umkehrbar' }; } },
  isolate_container: { risk: 'intrusive', requiresHelper: true, label: 'Container isolieren',
    async preview(p) { return { kind: 'isolate_container', target: p.container, effect: `Container ${p.container} vom Netzwerk trennen`, reversible: true }; } },
  disable_ssh_key: { risk: 'intrusive', requiresHelper: true, label: 'SSH-Key deaktivieren',
    async preview(p) { return { kind: 'disable_ssh_key', target: `${p.user}:${p.fp}`, effect: `SSH-Key ${p.fp} von ${p.user} deaktivieren`, reversible: true }; } },
  quarantine_file: { risk: 'intrusive', requiresHelper: true, label: 'Datei in Quarantäne',
    async preview(p) { return { kind: 'quarantine_file', target: p.path, effect: `Datei ${p.path} nach Quarantaene verschieben`, reversible: true }; } },
  block_egress: { risk: 'intrusive', requiresHelper: true, label: 'Ausgehende Verbindung sperren',
    async preview(p) { return { kind: 'block_egress', target: `${p.ip}:${p.port || '*'}`, effect: `Ausgehend zu ${p.ip}:${p.port || '*'} blockieren`, reversible: true }; } },
  // Port schliessen: nur ueber den privilegierten Helper, nie automatisch. Die
  // Vorschau/Schutzpruefung (SSH/Management/Dashboard) liefert portClassify.
  close_port: { risk: 'intrusive', requiresHelper: true, label: 'Port schliessen',
    // SSH-, Dashboard-, Web- (80/443) und Mail-Ports sind nie Ziel - auch nicht als Vorschlag.
    guard(p) {
      const c = protectedTargets.checkPort(p.port);
      return c.protected ? { ok: false, reason: `Port ${p.port} ist geschuetzt: ${c.reasons.map((r) => protectedTargets.REASON_TEXT[r] || r).join(', ')}`, codes: c.reasons } : { ok: true };
    },
    async preview(p) { return { kind: 'close_port', target: `${(p.proto || 'tcp').toUpperCase()}/${p.port}`, effect: `Eingehend auf Port ${p.port} verwerfen (drop)`, reversible: true, warning: 'SSH/Management/Dashboard werden geschuetzt' }; } },
};

function kindDef(kind) {
  return KINDS[kind] || null;
}

/** Dry-Run: beschreibt die Aenderung, aendert nichts. */
async function preview(kind, params = {}) {
  const def = kindDef(kind);
  if (!def) return { ok: false, error: `Unbekannte Aktion: ${kind}` };
  const pv = await def.preview(params);
  const g = def.guard ? def.guard(params) : { ok: true };
  return { ok: true, risk: def.risk, requiresHelper: def.requiresHelper, label: def.label, preview: pv, guard: { ok: g.ok, reason: g.reason || null, codes: g.codes || [] } };
}

/**
 * Fuehrt eine Aktion aus. manual=true umgeht das Modus-Gate (vom Admin bewusst
 * ausgeloest), automatisch wird ueber den Protection-Modus entschieden.
 */
/*
 * Zusatzoptionen fuer den Freigabe-Workflow (Etappe 4, decisions.js); ohne sie
 * verhaelt sich apply() wie bisher:
 *   requireBackup       Backup (def.snapshot) VOR der Aenderung; ohne Backup keine Aenderung
 *   onBackup(backup)    Rueckruf, um das Backup vor der Ausfuehrung zu persistieren
 *   extraHealthchecks   (runResult) => [checks] – zusaetzliche Checks nach der Aenderung
 *   actionId            vorgegebene ID (Verknuepfung Entscheidung <-> Aktion)
 */
async function apply(kind, params = {}, { manual = false, reason = '', evidence = [], confidence = 0, ttlSeconds = DEFAULT_TTL_SECONDS, source = 'engine', requireBackup = false, onBackup = null, extraHealthchecks = null, actionId: presetId = null } = {}) {
  const def = kindDef(kind);
  if (!def) return { ok: false, error: `Unbekannte Aktion: ${kind}` };

  // Modus-Gate fuer automatische Aktionen.
  if (!manual && !protectionMode.shouldAutoApply(def.risk)) {
    const ev = events.record({ source, type: `action-suppressed:${kind}`, severity: 'info', confidence, evidence, recommendedActions: [kind] });
    return { ok: false, suppressed: true, mode: protectionMode.current(), eventId: ev.eventId, reason: `Modus ${protectionMode.current()}: Aktion nicht automatisch ausgefuehrt` };
  }

  // (1) Pre-Apply-Guard: Firewall-/Selbstaussperr-/Schutzport-Pruefung VOR jeder
  //     Aenderung - auch vor privilegierten (Helper-)Aktionen.
  if (def.guard) {
    const g = def.guard(params);
    if (!g.ok) {
      events.record({ source, type: `action-blocked:${kind}`, severity: 'medium', confidence, evidence });
      return { ok: false, blocked: true, reason: g.reason, codes: g.codes || [] };
    }
  }

  // Privilegierte Aktion ohne Helper: ehrliche Vorschau + kein Fake-Vollzug.
  if (def.requiresHelper) {
    const pv = await def.preview(params);
    const actionId = crypto.randomUUID();
    const rec = { actionId, timestamp: new Date().toISOString(), kind, target: pv.target || null, mode: protectionMode.current(), dryRun: true, applied: false, rolledBack: false, backup: null, expiresAt: null, detail: 'benoetigt privilegierten Helper (spaetere Stufe)' };
    db.get().recordAction(rec);
    events.record({ source, type: `action-needs-helper:${kind}`, severity: 'medium', confidence, evidence, recommendedActions: [kind] });
    return { ok: false, requiresHelper: true, actionId, preview: pv, reason: 'Diese Aktion erfordert den privilegierten Helper (noch nicht freigeschaltet).' };
  }

  const actionId = presetId || crypto.randomUUID();
  const ttl = parseTtl(ttlSeconds);
  const expiresAt = ttl ? new Date(Date.now() + ttl * 1000).toISOString() : null;
  const target = (await def.preview(params)).target || null;

  // (1b) Backup VOR der Aenderung (Freigabe-Workflow): ohne Backup keine Aenderung.
  let preBackup = null;
  if (requireBackup) {
    try {
      if (typeof def.snapshot !== 'function') throw new Error('keine Backup-Funktion fuer diese Aktion');
      preBackup = await def.snapshot(params);
      if (!preBackup || typeof preBackup !== 'object') throw new Error('Backup leer');
      if (typeof onBackup === 'function') await onBackup(preBackup);
      db.get().recordAction({ actionId, timestamp: new Date().toISOString(), kind, target, mode: protectionMode.current(), dryRun: false, applied: false, rolledBack: false, backup: preBackup, expiresAt, detail: 'Backup gesichert, Ausfuehrung laeuft' });
    } catch (err) {
      events.record({ source, type: `action-backup-failed:${kind}`, severity: 'medium', confidence, evidence });
      return { ok: false, backupFailed: true, error: 'Backup fehlgeschlagen - keine Aenderung ausgefuehrt', detail: String((err && err.message) || err).slice(0, 200) };
    }
  }

  // (2) Ausfuehren und Vorzustand sichern (Backup).
  const res = await def.run(params);
  if (res.ok && preBackup) res.backup = { ...(res.backup || {}), ...preBackup };
  if (!res.ok && preBackup) {
    db.get().setActionState(actionId, { applied: false, detail: `Ausfuehrung fehlgeschlagen: ${res.detail || ''}` });
    return { ok: false, actionId, detail: res.detail, error: 'Ausfuehrung fehlgeschlagen', backup: preBackup };
  }
  if (!res.ok) {
    db.get().recordAction({ actionId, timestamp: new Date().toISOString(), kind, target, mode: protectionMode.current(), dryRun: false, applied: false, rolledBack: false, backup: res.backup || null, expiresAt: null, detail: `Ausfuehrung fehlgeschlagen: ${res.detail || ''}`, reason, evidence, confidence });
    return { ok: false, actionId, detail: res.detail, error: 'Ausfuehrung fehlgeschlagen' };
  }

  // (3) Audit-Event + Aktionssatz (angewandt). Begruendung/Beweise fuer die
  //     Detailansicht mitschreiben (nur Dokumentation, keine Logikaenderung).
  if (preBackup) db.get().setActionState(actionId, { applied: true, detail: res.detail || null });
  else db.get().recordAction({ actionId, timestamp: new Date().toISOString(), kind, target, mode: protectionMode.current(), dryRun: false, applied: true, rolledBack: false, backup: res.backup || null, expiresAt, detail: res.detail || null, reason, evidence, confidence, healthcheck: 'pending' });
  events.record({ source, type: `action:${kind}`, severity: 'high', confidence, evidence, recommendedActions: [], affectedService: params.service || null, sourceIp: params.ip || null });

  // (4) Healthcheck NACH der Aenderung - schlaegt er fehl, automatisch zurueckrollen.
  const checks = [...(def.healthchecks ? def.healthchecks(params) : []), ...(typeof extraHealthchecks === 'function' ? extraHealthchecks(res) || [] : [])];
  const hc = await healthcheck.runChecks(checks);
  if (!hc.ok) {
    let undo = { ok: false };
    if (def.undo) undo = await def.undo(res.backup || {});
    db.get().setActionState(actionId, { rolledBack: true, applied: false, healthcheck: 'failed', detail: `Healthcheck fehlgeschlagen (${hc.failed.reason}) -> ${undo.ok ? 'zurueckgerollt' : 'Rollback-Fehler'}` });
    events.record({ source, type: `action-rolledback:${kind}`, severity: 'medium', confidence, evidence: [...evidence, hc.failed.reason] });
    return { ok: false, actionId, healthcheckFailed: true, reason: hc.failed.reason, rolledBack: undo.ok, undoDetail: undo.detail || null, healthchecks: hc.results, detail: 'Aenderung nach fehlgeschlagenem Healthcheck automatisch zurueckgerollt' };
  }

  db.get().setActionState(actionId, { healthcheck: 'ok' });
  return { ok: true, actionId, expiresAt, backup: res.backup || null, detail: res.detail, healthcheck: 'ok', healthchecks: hc.results, raw: res.raw || null };
}

/** Macht eine zuvor angewandte Aktion ueber ihr Backup rueckgaengig. */
async function rollback(actionId) {
  const rec = db.get().getAction(actionId);
  if (!rec) return { ok: false, error: 'Aktion nicht gefunden' };
  if (rec.rolledBack) return { ok: true, alreadyRolledBack: true };
  const def = kindDef(rec.kind);
  if (!def || !def.undo) return { ok: false, error: 'Keine Rollback-Funktion fuer diese Aktion' };
  const res = await def.undo(rec.backup || {});
  if (res.ok) {
    db.get().setActionState(actionId, { rolledBack: true, detail: `rolled back: ${res.detail || ''}` });
    events.record({ source: 'engine', type: `rollback:${rec.kind}`, severity: 'info', confidence: 1 });
  }
  return res;
}

/** Faellige temporaere Aktionen automatisch zuruecknehmen (z.B. Zeit-Sperren). */
async function sweepExpired() {
  const now = new Date().toISOString();
  const expired = db.get().expiredActions(now);
  const done = [];
  const failed = [];
  for (const a of expired) {
    // Ein fehlschlagendes Rollback darf die uebrigen Ablaeufe nicht blockieren.
    try {
      const r = await rollback(a.actionId);
      if (r.ok) done.push(a.actionId); else failed.push(a.actionId);
    } catch { failed.push(a.actionId); }
  }
  return { swept: done.length, actionIds: done, failed };
}

/**
 * Reine Ableitung eines Anzeige-Status aus einem Aktions-Datensatz.
 * Veraendert NICHTS an der Aktions-, Agent- oder Firewall-Logik - dient nur der
 * Darstellung/Filterung im Dashboard. Werte: proposed | applied | expired |
 * rolledback | failed.
 */
function status(rec, nowIso = new Date().toISOString()) {
  if (!rec) return 'failed';
  if (rec.rolledBack === true) return 'rolledback';
  if (rec.dryRun === true) return 'proposed';
  if (rec.applied === true) {
    if (rec.expiresAt && rec.expiresAt <= nowIso) return 'expired';
    return 'applied';
  }
  return 'failed';
}

function list(limit) {
  const now = new Date().toISOString();
  return db.get().listActions(limit).map((a) => ({ ...a, status: status(a, now) }));
}

module.exports = { KINDS, preview, apply, rollback, sweepExpired, list, status, kindDef };
