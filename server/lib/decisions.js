'use strict';

/**
 * decisions.js – Etappe 4: Entscheidungen mit MANUELLER Freigabe.
 *
 * Ablauf (der einzige Weg, auf dem eine Empfehlung von Sentinel oder Copilot
 * zu einer Aenderung werden kann – und nur durch einen Admin-Klick):
 *
 *   propose()  Dry-Run ueber actions.preview(): Aenderung, Dienst, Risiko,
 *              Offline-Auswirkung, Ablaufzeit, Rollback, Backup, Healthchecks.
 *              Aendert NICHTS (nur der Entscheidungssatz + Audit-Event).
 *   approve()  nur mit dem Hash genau dieser Vorschau, innerhalb des
 *              Freigabefensters (10 min). Die HTTP-Schicht prueft vorher Admin,
 *              Session, CSRF/Origin, Readonly und Re-Auth (Passwort + MFA).
 *              Dann ueber actions.apply(): Pre-Apply-Guard -> Backup (vorher,
 *              persistiert) -> Ausfuehrung (Blockliste + Firewall-Warteschlange
 *              des Agenten) -> Healthchecks (Management, Admin-IP nicht gesperrt,
 *              Agent-Ergebnis, Erreichbarkeit Website/Dashboard/SSH/Mail) ->
 *              bei Fehler automatisches Rollback.
 *   reject()   verwirft eine Vorschau.
 *   rollback() nimmt eine angewandte Entscheidung ueber ihr Backup zurueck.
 *   Ablauf     zeitlich begrenzte Aktionen nimmt der Agent automatisch zurueck
 *              (actions.sweepExpired); der Status wird beim Lesen abgeleitet.
 *
 * Freigebbar ist ausschliesslich block_ip (einzelne IP, Ablaufzeit 5 min–24 h).
 * Nicht angeboten: Emergency-Lockdown, Port schliessen, Dienste stoppen,
 * Rate-Limit (wirkt erst nach Neustart, nicht per Healthcheck pruefbar) und
 * alle Helper-Aktionen. Sentinel und Copilot rufen dieses Modul nie auf.
 *
 * Audit: Entscheidungs-ID, Art, Ziel, Benutzer, Ergebnis. Nie Passwoerter,
 * MFA-Codes, Session-IDs, Cookies, CSRF-Token oder API-Keys.
 */

const crypto = require('crypto');
const net = require('net');

const EXECUTABLE = new Set(['block_ip']);
const NOT_OFFERED = {
  emergency_lockdown: 'Kein Emergency-Lockdown ueber den Freigabe-Workflow.',
  tighten_ratelimit: 'Wirkt erst nach einem Neustart und ist per Healthcheck nicht pruefbar - nicht freigebbar.',
  close_port: 'Ports werden ueber den Freigabe-Workflow nicht geschlossen (privilegierter Helper nicht freigeschaltet).',
  stop_process: 'Benoetigt den privilegierten Helper (nicht freigeschaltet).',
  isolate_container: 'Benoetigt den privilegierten Helper (nicht freigeschaltet).',
  disable_ssh_key: 'Benoetigt den privilegierten Helper (nicht freigeschaltet).',
  quarantine_file: 'Benoetigt den privilegierten Helper (nicht freigeschaltet).',
  block_egress: 'Benoetigt den privilegierten Helper (nicht freigeschaltet).',
};
const TTL_MIN = 300;
const TTL_MAX = 24 * 3600;
const TTL_DEFAULT = 3600;
const APPROVAL_WINDOW_MS = 10 * 60 * 1000;
const AGENT_WAIT_MS = 15000;
const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const INCIDENT_ID_RE = /^[A-Za-z0-9_-]{1,100}$/;
const USER_RE = /^[A-Za-z0-9._@-]{1,64}$/;
const SOURCES = new Set(['sentinel', 'copilot', 'manual']);

class DecisionError extends Error {
  constructor(code, status = 400, detail = null) { super(code); this.code = code; this.status = status; this.detail = detail; }
}

function fmtTtl(sec) {
  if (sec % 3600 === 0) return `${sec / 3600} h`;
  return `${Math.round(sec / 60)} min`;
}

function create(deps = {}) {
  const actions = deps.actions || require('./actions');
  const blocklist = deps.blocklist || require('./blocklist');
  const reachability = deps.reachability || require('./reachability');
  const protectedTargets = deps.protectedTargets || require('./protectedTargets');
  const fwQueue = deps.fwQueue || require('./fwCommandQueue');
  const getDb = deps.db || (() => require('./db').get());
  const audit = deps.audit || ((ev) => { try { require('./events').record(ev); } catch { /* egal */ } });
  const now = deps.now || (() => Date.now());
  const env = deps.env || process.env;
  const agentWaitMs = Number.isFinite(deps.agentWaitMs) ? deps.agentWaitMs : (Number(env.DECISIONS_AGENT_WAIT_MS) || AGENT_WAIT_MS);
  const pollMs = deps.pollMs || 250;
  const probes = deps.probes || {};
  const isRoot = deps.isRoot || (() => typeof process.getuid === 'function' && process.getuid() === 0);
  const redact = (t, n = 200) => { try { return require('./sentinel/redact').sanitizeField(String(t || ''), n); } catch { return String(t || '').slice(0, n); } };

  const iso = (ms) => new Date(ms).toISOString();
  const save = (d) => { d.updatedAt = iso(now()); getDb().saveDecision(d); return d; };
  const auditEvt = (type, d, extra = {}, severity = 'info') => {
    const ev = [`decision=${d.decisionId}`, `kind=${d.kind}`, `target=${d.target}`];
    for (const [k, v] of Object.entries(extra)) if (v != null) ev.push(`${k}=${String(v).slice(0, 120)}`);
    try { audit({ source: 'decisions', type, severity, confidence: 1, evidence: ev, sourceIp: d.target || null, recommendedActions: [] }); } catch { /* egal */ }
  };
  const hashOf = (d) => crypto.createHash('sha256').update(JSON.stringify({ id: d.decisionId, kind: d.kind, target: d.target, ttl: d.ttlSeconds })).digest('hex');

  function validTtl(v) {
    if (v == null || v === '') return TTL_DEFAULT;
    const n = Number(v);
    if (!Number.isInteger(n) || n < TTL_MIN || n > TTL_MAX) throw new DecisionError('invalid-ttl', 400, { min: TTL_MIN, max: TTL_MAX });
    return n;
  }

  /** Vorschau-Text: genau was passiert, wen es betrifft, was offline gehen kann. */
  function buildPreview({ ip, ttlSeconds, pv, alreadyBlocked, affectedService }) {
    const ports = protectedTargets.checkPort(22, env).list;
    const viaAgent = !isRoot();
    return {
      change: alreadyBlocked
        ? `IP ${ip} ist bereits gesperrt - eine Freigabe aendert nichts an der Firewall.`
        : `IP ${ip} wird fuer ${fmtTtl(ttlSeconds)} gesperrt (App-Blockliste + nftables-Set ${net.isIP(ip) === 6 ? 'blackhole_v6' : 'blackhole_v4'}${viaAgent ? ' ueber den Servnix-Agenten' : ''}).`,
      service: `Firewall des Servers (nftables, Tabelle servnix_fw) und Servnix-Blockliste${affectedService ? `; Ausloeser betraf: ${affectedService}` : ''}.`,
      affectedService: affectedService || null,
      risk: 'low',
      riskText: 'Gering: zielgerichtet, zeitlich begrenzt, jederzeit umkehrbar. Hinter einer IP koennen mehrere Nutzer stehen (NAT, Proxy, CDN) - sie waeren fuer die Dauer ebenfalls gesperrt.',
      offlineImpact: {
        website: false, dashboard: false, ssh: false, mail: false,
        text: `Website, Dashboard, SSH und Mail bleiben fuer alle anderen erreichbar; nur Verbindungen von ${ip} werden verworfen. Geschuetzte Ports (${ports.join(', ')}) werden nicht veraendert.`,
      },
      ttlSeconds,
      expiresIfApprovedNow: iso(now() + ttlSeconds * 1000),
      rollback: {
        available: true,
        automatic: 'bei fehlgeschlagenem Healthcheck sofort',
        onExpiry: `nach ${fmtTtl(ttlSeconds)} automatisch durch den Agenten`,
        manual: 'jederzeit ueber "Zuruecknehmen" (Admin, Re-Auth)',
      },
      backup: 'Vorzustand der Blockliste fuer diese IP wird VOR der Aenderung gesichert.',
      healthchecks: ['Management-Allowlist intakt', 'Admin-IP nicht gesperrt', 'Ergebnis des Agenten (nftables)', 'Erreichbarkeit Website/Dashboard/SSH/Mail vorher/nachher'],
      dryRun: pv,
      alreadyBlocked,
      auto: false,
      requiresApproval: true,
    };
  }

  /* ------------------------------------------------------------ Vorschau */

  async function propose({ kind, params = {}, ttlSeconds, source = 'manual', incidentId = null, analysisId = null, requestedBy, adminIps = [] } = {}) {
    if (typeof kind !== 'string' || !kind) throw new DecisionError('invalid-kind');
    if (NOT_OFFERED[kind]) throw new DecisionError('kind-not-allowed', 400, NOT_OFFERED[kind]);
    if (!EXECUTABLE.has(kind)) throw new DecisionError('unknown-kind');
    if (!USER_RE.test(String(requestedBy || ''))) throw new DecisionError('invalid-user', 403);
    if (!SOURCES.has(source)) throw new DecisionError('invalid-source');
    if (incidentId != null && !INCIDENT_ID_RE.test(String(incidentId))) throw new DecisionError('invalid-incident-id');
    if (analysisId != null && !INCIDENT_ID_RE.test(String(analysisId))) throw new DecisionError('invalid-analysis-id');
    const unknown = Object.keys(params || {}).filter((k) => k !== 'ip');
    if (unknown.length) throw new DecisionError('unknown-param', 400, unknown.slice(0, 5));
    const ip = blocklist.normalizeIp(params.ip);
    if (!ip || net.isIP(ip) === 0) throw new DecisionError('invalid-ip');
    const ttl = validTtl(ttlSeconds);

    const pv = await actions.preview(kind, { ip, adminIps });
    const guard = pv.guard || { ok: true };
    const alreadyBlocked = Boolean(blocklist.listBlocked()[ip]);
    let affectedService = null;
    if (incidentId) { try { const inc = getDb().sentinelGetIncident(incidentId); affectedService = inc && inc.affectedService ? String(inc.affectedService).slice(0, 60) : null; } catch { /* egal */ } }

    const t = now();
    const d = {
      decisionId: crypto.randomUUID(),
      createdAt: iso(t), updatedAt: iso(t),
      status: guard.ok ? 'proposed' : 'blocked',
      kind, target: ip, ttlSeconds: ttl,
      source, incidentId: incidentId || null, analysisId: analysisId || null,
      requestedBy,
      preview: buildPreview({ ip, ttlSeconds: ttl, pv: pv.preview || null, alreadyBlocked, affectedService }),
      guard: { ok: guard.ok, reason: guard.reason || null, codes: guard.codes || [] },
      approvalExpiresAt: guard.ok ? iso(t + APPROVAL_WINDOW_MS) : null,
      previewHash: null,
      history: [{ at: iso(t), event: guard.ok ? 'proposed' : 'blocked', by: requestedBy }],
    };
    d.previewHash = hashOf(d);
    save(d);
    auditEvt(guard.ok ? 'decision-proposed' : 'decision-blocked', d, { user: requestedBy, source, guard: guard.ok ? 'ok' : (guard.codes || []).join('+') || 'blocked' });
    return view(d);
  }

  /* ------------------------------------------------------------ Freigabe */

  function load(id) {
    if (!ID_RE.test(String(id || ''))) throw new DecisionError('invalid-decision-id');
    const d = getDb().getDecision(id);
    if (!d) throw new DecisionError('not-found', 404);
    return d;
  }

  async function waitForAgent(requestId) {
    const deadline = now() + agentWaitMs;
    for (;;) {
      let job = null;
      try { job = fwQueue.get(requestId); } catch { job = null; }
      if (job && job.status === 'success') return { ok: true, check: 'firewall-agent', detail: 'Agent hat die Sperre in nftables gesetzt' };
      if (job && (job.status === 'failed' || job.status === 'expired')) return { ok: false, check: 'firewall-agent', reason: `Agent-Auftrag ${job.status}${job.error ? `: ${String(job.error).slice(0, 120)}` : ''}` };
      if (now() >= deadline) return { ok: false, soft: true, check: 'firewall-agent', reason: 'Agent hat den Auftrag noch nicht ausgefuehrt (App-Sperre aktiv, nftables ausstehend)' };
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }

  async function approve(id, { user, confirmHash, reason, adminIps = [] } = {}) {
    const d = load(id);
    if (!USER_RE.test(String(user || ''))) throw new DecisionError('invalid-user', 403);
    if (d.status !== 'proposed') throw new DecisionError('not-approvable', 409, d.status);
    if (Date.parse(d.approvalExpiresAt) <= now()) {
      d.status = 'preview-expired'; d.history.push({ at: iso(now()), event: 'preview-expired' }); save(d);
      auditEvt('decision-preview-expired', d, { user });
      throw new DecisionError('preview-expired', 409);
    }
    if (typeof confirmHash !== 'string' || confirmHash !== d.previewHash) throw new DecisionError('preview-mismatch', 409);
    const why = redact(reason, 200);

    // Sperre gegen Doppel-Freigabe (synchron vor dem ersten await).
    d.status = 'applying'; d.approvedBy = user; d.approvedAt = iso(now()); d.reason = why || null;
    d.history.push({ at: d.approvedAt, event: 'approved', by: user });
    save(d);
    auditEvt('decision-approved', d, { user });

    let before;
    try { before = await reachability.snapshot({ env, probes }); } catch (e) { before = null; }
    d.reachability = { before, after: null };

    const ips = [...new Set(adminIps.filter(Boolean))];
    const res = await actions.apply(d.kind, { ip: d.target, adminIps: ips, reason: `Freigabe ${d.decisionId} durch ${user}`, source: 'dashboard' }, {
      manual: true, source: 'decision', reason: why || `Freigabe ${d.decisionId}`, evidence: [`decision=${d.decisionId}`], confidence: 1,
      ttlSeconds: d.ttlSeconds, requireBackup: true, actionId: crypto.randomUUID(),
      onBackup: (b) => { d.backup = b; d.history.push({ at: iso(now()), event: 'backup-saved' }); save(d); },
      extraHealthchecks: (runRes) => [
        () => {
          const blocked = ips.filter((x) => blocklist.isBlocked(x));
          return blocked.length ? { ok: false, check: 'admin-ip', reason: `Admin-IP gesperrt: ${blocked.join(', ')}` } : { ok: true, check: 'admin-ip' };
        },
        async () => {
          const nft = runRes && runRes.raw && runRes.raw.nft;
          if (runRes && runRes.raw && runRes.raw.alreadyBlocked) return { ok: true, check: 'firewall-agent', detail: 'war bereits gesperrt' };
          if (!nft) return { ok: false, check: 'firewall-agent', reason: 'kein Firewall-Ergebnis' };
          if (nft.ok === true) return { ok: true, check: 'firewall-agent', detail: 'nftables direkt gesetzt' };
          if (nft.pending && nft.requestId) return waitForAgent(nft.requestId);
          return { ok: false, check: 'firewall-agent', reason: `nftables-Sperre fehlgeschlagen${nft.error ? `: ${String(nft.error).slice(0, 120)}` : ''}` };
        },
        async () => {
          if (!before) return { ok: false, soft: true, check: 'reachability', reason: 'Erreichbarkeit vorher nicht pruefbar' };
          let after;
          try { after = await reachability.snapshot({ env, probes }); } catch { return { ok: false, check: 'reachability', reason: 'Erreichbarkeit nachher nicht pruefbar' }; }
          d.reachability.after = after;
          const c = reachability.compare(before, after);
          return c.ok ? { ok: true, check: 'reachability', unchecked: c.unchecked } : { ok: false, check: 'reachability', reason: `nicht mehr erreichbar: ${c.regressions.join(', ')}` };
        },
      ],
    });

    d.actionId = res.actionId || null;
    d.healthchecks = (res.healthchecks || []).map((h) => ({ check: h.check || 'management', ok: h.ok === true, soft: h.soft === true, reason: h.reason || null }));
    if (res.ok) {
      d.status = 'applied'; d.expiresAt = res.expiresAt || null;
      d.agentPending = d.healthchecks.some((h) => h.check === 'firewall-agent' && h.soft);
      d.history.push({ at: iso(now()), event: 'applied' });
      auditEvt('decision-applied', d, { user, actionId: d.actionId, expiresAt: d.expiresAt, agent: d.agentPending ? 'pending' : 'done' }, 'high');
    } else if (res.healthcheckFailed) {
      d.status = res.rolledBack ? 'rolledback' : 'rollback-failed';
      d.rollbackReason = String(res.reason || '').slice(0, 200);
      d.history.push({ at: iso(now()), event: res.rolledBack ? 'auto-rollback' : 'rollback-failed', reason: d.rollbackReason });
      auditEvt(res.rolledBack ? 'decision-auto-rollback' : 'decision-rollback-failed', d, { user, actionId: d.actionId, reason: d.rollbackReason }, 'high');
    } else if (res.blocked) {
      d.status = 'blocked'; d.guard = { ok: false, reason: res.reason || null, codes: res.codes || [] };
      d.history.push({ at: iso(now()), event: 'blocked-at-apply' });
      auditEvt('decision-blocked', d, { user, guard: (res.codes || []).join('+') || 'blocked' }, 'medium');
    } else {
      d.status = 'failed'; d.error = res.backupFailed ? 'backup-failed' : 'apply-failed';
      d.history.push({ at: iso(now()), event: d.error });
      auditEvt('decision-failed', d, { user, error: d.error }, 'medium');
    }
    save(d);
    return view(d);
  }

  function reject(id, { user } = {}) {
    const d = load(id);
    if (!USER_RE.test(String(user || ''))) throw new DecisionError('invalid-user', 403);
    if (d.status !== 'proposed' && d.status !== 'blocked') throw new DecisionError('not-rejectable', 409, d.status);
    d.status = 'rejected'; d.history.push({ at: iso(now()), event: 'rejected', by: user });
    save(d);
    auditEvt('decision-rejected', d, { user });
    return view(d);
  }

  async function rollback(id, { user } = {}) {
    const d = load(id);
    if (!USER_RE.test(String(user || ''))) throw new DecisionError('invalid-user', 403);
    const v = view(d);
    if (v.status !== 'applied') throw new DecisionError('not-rollbackable', 409, v.status);
    const r = await actions.rollback(d.actionId);
    if (!r.ok) { auditEvt('decision-rollback-failed', d, { user, error: String(r.error || r.detail || 'rollback-failed').slice(0, 120) }, 'high'); throw new DecisionError('rollback-failed', 500, String(r.error || r.detail || '').slice(0, 200)); }
    d.status = 'rolledback'; d.rolledBackBy = user; d.history.push({ at: iso(now()), event: 'manual-rollback', by: user });
    save(d);
    auditEvt('decision-rollback', d, { user, actionId: d.actionId });
    return view(d);
  }

  /* ------------------------------------------------------------ Lesen */

  /** Status beim Lesen ableiten (Ablauf, Rollback durch den Agenten). */
  function view(d) {
    if (!d) return null;
    const out = { ...d };
    if (out.status === 'proposed' && Date.parse(out.approvalExpiresAt) <= now()) out.status = 'preview-expired';
    if (out.status === 'applied' && out.actionId) {
      let a = null;
      try { a = getDb().getAction(out.actionId); } catch { a = null; }
      const exp = (a && a.expiresAt) || out.expiresAt; // massgeblich: Ablauf der Aktion (sweepExpired)
      if (a && a.rolledBack) out.status = exp && Date.parse(exp) <= now() && !out.rolledBackBy ? 'expired' : 'rolledback';
      else if (exp && Date.parse(exp) <= now()) out.expiryPending = true; // faellig, Agent nimmt zurueck
    }
    out.approvable = out.status === 'proposed';
    return out;
  }

  function get(id) { return view(load(id)); }
  function list(limit = 50) { return getDb().listDecisions({ limit }).map(view); }

  /**
   * Vorschlaege zu einem Incident: Regel-Empfehlung (Sentinel) ist massgeblich;
   * die Copilot-Analyse ist nur ein Hinweis. Faellt Copilot/der Provider aus,
   * bleibt der regelbasierte Vorschlag vollstaendig nutzbar. Erzeugt nichts.
   */
  function suggestions(incidentId) {
    if (!INCIDENT_ID_RE.test(String(incidentId || ''))) throw new DecisionError('invalid-incident-id');
    let inc = null;
    try { inc = getDb().sentinelGetIncident(incidentId); } catch { inc = null; }
    if (!inc) throw new DecisionError('incident-not-found', 404);
    const rec = inc.recommendation && typeof inc.recommendation === 'object' ? inc.recommendation : null;
    const rules = rec ? {
      type: rec.type || 'observe', target: rec.target || null, text: rec.text || null,
      suggestedTtlSeconds: rec.suggestedTtlSeconds || null, downgrades: Array.isArray(rec.downgrades) ? rec.downgrades.slice(0, 10) : [],
    } : { type: 'observe', target: null, text: null, suggestedTtlSeconds: null, downgrades: [] };
    let copilot;
    try {
      const a = getDb().latestCopilotAnalysis(incidentId);
      copilot = a && a.result
        ? { available: true, analysisId: a.analysisId, status: a.status, at: a.at, recommendedNextStep: a.result.recommendedNextStep || null, confidence: a.result.confidence ?? null, requiresApproval: true }
        : { available: false, reason: 'no-analysis' };
    } catch { copilot = { available: false, reason: 'copilot-unavailable' }; }
    const proposal = rules.type === 'block_ip' && rules.target
      ? { kind: 'block_ip', params: { ip: rules.target }, ttlSeconds: Math.min(Math.max(Number(rules.suggestedTtlSeconds) || TTL_DEFAULT, TTL_MIN), TTL_MAX), source: copilot.available ? 'copilot' : 'sentinel', analysisId: copilot.available ? copilot.analysisId : null }
      : null;
    return { incidentId, status: inc.status, severity: inc.severity, rules, copilot, proposal, auto: false, note: proposal ? 'Vorschlag - es wird nichts ausgefuehrt, bevor ein Admin die Vorschau ausdruecklich freigibt.' : 'Keine freigebbare Aktion: beobachten bzw. manuell pruefen.' };
  }

  return { propose, approve, reject, rollback, get, list, suggestions, view };
}

module.exports = { create, DecisionError, EXECUTABLE, NOT_OFFERED, TTL_MIN, TTL_MAX, TTL_DEFAULT, APPROVAL_WINDOW_MS, AGENT_WAIT_MS, ID_RE };
