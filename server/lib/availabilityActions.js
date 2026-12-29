'use strict';

/**
 * availabilityActions.js – Unterstufe 4: NUR Dry-Run & Vorschau.
 *
 * Dieses Modul fuehrt KEINE Aktion aus. Es bildet eine Empfehlung auf eine
 * geplante Aktion ab und erzeugt eine Dry-Run-Vorschau ueber das bestehende
 * Aktions-Framework (actions.preview laeuft rein lesend: es ruft nur die
 * preview()-Funktion der Aktion auf und veraendert nichts).
 *
 * Es gibt bewusst KEINE apply()-Funktion hier – eine Ausfuehrung (mit manueller
 * Freigabe) kommt erst in einer spaeteren Stufe.
 */

const actions = require('./actions');
const allowlist = require('./allowlist');

const DEFAULT_EXPIRY = 1800; // 30 min

/** Bildet eine Empfehlung auf eine geplante (noch NICHT ausgefuehrte) Aktion ab. */
function planFor(rec, ctx = {}) {
  if (!rec || !rec.actionable) {
    return { actionable: false, manual: true, actionKind: null, params: null };
  }
  switch (rec.action) {
    case 'block-confirmed-source': {
      const ip = rec.target && rec.target.ip;
      if (!ip) return { actionable: false, manual: true, actionKind: null, params: null };
      return { actionable: true, actionKind: 'block_ip', params: { ip } };
    }
    case 'tighten-ratelimit': {
      const current = Number(ctx.currentRateLimit || process.env.RATE_LIMIT_MAX_REQUESTS || 120);
      // Konservativ halbieren, aber nicht unter 10 (Settings-Minimum).
      const suggested = Math.max(10, Math.floor(current / 2));
      return { actionable: true, actionKind: 'tighten_ratelimit', params: { max: suggested, from: current } };
    }
    default:
      return { actionable: false, manual: true, actionKind: null, params: null };
  }
}

/**
 * Erzeugt die Dry-Run-Vorschau zu einer Empfehlung. Fuehrt NICHTS aus.
 * @returns Plan inkl. preview (aus dem Aktions-Framework), geplanten
 *          Sicherheitsschritten und Erreichbarkeits-Nachpruefungsplan.
 */
async function dryRun(rec, ctx = {}) {
  const plan = planFor(rec, ctx);
  const base = {
    recommendationId: rec && rec.id,
    action: rec && rec.action,
    affectedService: rec && rec.affectedService,
    confidence: rec && rec.confidence,
    couldTakeWebsiteOffline: !!(rec && rec.couldTakeWebsiteOffline),
    wouldExecute: false,              // Dry-Run: niemals ausfuehren
    requiresApproval: true,
    expirySec: DEFAULT_EXPIRY,
  };

  if (!plan.actionable) {
    return {
      ...base,
      actionable: false,
      manual: true,
      note: 'Diese Empfehlung ist eine manuelle Massnahme – keine automatisierbare Aktion mit Vorschau.',
    };
  }

  // Schutz: eine Sperre darf nie eine Allowlist-/Management-IP treffen.
  let protectedReason = null;
  if (plan.actionKind === 'block_ip' && plan.params.ip && allowlist.isAllowlisted(plan.params.ip)) {
    protectedReason = 'allowlist';
  }

  // Dry-Run-Vorschau ueber das Aktions-Framework (laeuft rein lesend).
  const pv = await actions.preview(plan.actionKind, plan.params);

  return {
    ...base,
    actionable: true,
    actionKind: plan.actionKind,
    params: plan.params,
    protected: !!protectedReason,
    protectedReason,
    preview: pv && pv.preview ? pv.preview : null,
    risk: pv ? pv.risk : null,
    requiresHelper: pv ? pv.requiresHelper : null,
    // Geplante Sicherheitsschritte (werden ERST bei einer spaeteren Ausfuehrung real):
    backupPlanned: true,
    healthcheckPlanned: true,           // managementIntact VOR/NACH der Aenderung
    rollbackPlanned: true,
    reachabilityRecheckPlan:
      'Nach einer (spaeteren, manuell freigegebenen) Ausfuehrung wuerde die externe '
      + 'Website-Erreichbarkeit erneut geprueft; schlaegt sie fehl, erfolgt automatischer Rollback.',
  };
}

module.exports = { planFor, dryRun, DEFAULT_EXPIRY };
