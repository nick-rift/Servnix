'use strict';

/**
 * ai/agentWorker.js – laeuft NUR im Agenten. Verarbeitet die write-only
 * Auftraege des Dashboards (ai/handoff.js) und veroeffentlicht den
 * nicht sensiblen Key-Status (ai/stateStore.js).
 *
 * Audit-Events enthalten ausschliesslich Provider-ID und Aktion.
 * Log-Ausgaben enthalten nur Codes – nie einen Key oder Auftragsinhalt.
 */

const secretStore = require('./secretStore');
const oauthStore = require('./oauthStore');
const stateStore = require('./stateStore');
const handoff = require('./handoff');

function defaultAudit(evt) {
  try {
    require('../events').record({ source: 'ai', severity: 'info', type: evt.type, evidence: evt.evidence });
  } catch { /* Audit-Fehler stoppen nichts */ }
}

function publish(env) {
  try { stateStore.publishKeys(secretStore.allStatus({ env }), { env }); } catch { /* egal */ }
  try { stateStore.publishOAuth(oauthStore.allStatus({ env }), { env }); } catch { /* egal */ }
}

function keyHandlers({ env = process.env } = {}) {
  return {
    'set-key': async ({ provider, key }) => {
      if (!secretStore.KEY_PROVIDERS.includes(provider)) return { ok: false, reason: 'unknown-provider' };
      let st;
      try { st = secretStore.setKey(provider, key, { env }); } catch (e) { return { ok: false, reason: (e && e.code) || 'store-error' }; }
      try { stateStore.clearProvider(provider, { env }); } catch { /* egal */ }
      publish(env);
      return { ok: true, status: { configured: st.configured, source: st.source } };
    },
    'set-oauth': async ({ provider, oauth }) => {
      if (!oauthStore.PROVIDERS.includes(provider)) return { ok: false, reason: 'unknown-provider' };
      try {
        const st = oauthStore.saveCredential(provider, oauth, { env });
        publish(env);
        return { ok: true, status: { configured: st.configured, source: st.source } };
      } catch (e) { return { ok: false, reason: (e && e.code) || 'store-error' }; }
    },
    'remove-oauth': async ({ provider }) => {
      if (!oauthStore.PROVIDERS.includes(provider)) return { ok: false, reason: 'unknown-provider' };
      try {
        const r = oauthStore.removeCredential(provider, { env });
        publish(env);
        return { ok: true, removed: r.removed };
      } catch (e) { return { ok: false, reason: (e && e.code) || 'store-error' }; }
    },
    'remove-key': async ({ provider }) => {
      if (!secretStore.KEY_PROVIDERS.includes(provider)) return { ok: false, reason: 'unknown-provider' };
      let r;
      try { r = secretStore.removeKey(provider, { env }); } catch (e) { return { ok: false, reason: (e && e.code) || 'store-error' }; }
      try { stateStore.clearProvider(provider, { env }); } catch { /* egal */ }
      publish(env);
      return { ok: true, removed: r.removed, status: { configured: secretStore.status(provider, { env }).configured } };
    },
  };
}

/** Verbindungstest und Modellabruf (nur auf Admin-Auftrag, ueber das Gateway). */
function gatewayHandlers({ env = process.env, deps } = {}) {
  const gateway = require('./gateway');
  const known = new Set(['openai', 'anthropic', 'google-gemini', 'ollama', 'openai-compatible']);
  return {
    test: async ({ provider }) => {
      if (!known.has(provider)) return { ok: false, reason: 'unknown-provider' };
      const r = await gateway.testConnection(provider, { env, deps });
      return { ok: r.ok, status: r.status, reason: r.reason, model: r.model, latencyMs: r.latencyMs, modelListed: r.modelListed };
    },
    'copilot-analyze': async ({ incidentId }) => {
      const r = await require('./copilotJob').analyzeAndStore(incidentId, { env, deps });
      return { ok: r.ok, status: r.status || null, reason: r.reason || null };
    },
    'list-models': async ({ provider }) => {
      if (!known.has(provider)) return { ok: false, reason: 'unknown-provider' };
      const r = await gateway.listModels(provider, { env, deps });
      return r.ok ? { ok: true, count: r.count } : { ok: false, reason: r.reason };
    },
  };
}

/** Im Agenten starten. */
function start({ env = process.env, extraHandlers = {}, log = console.log, audit = defaultAudit, intervalMs, deps } = {}) {
  publish(env);
  const worker = handoff.start({ env, handlers: { ...keyHandlers({ env }), ...gatewayHandlers({ env, deps }), ...extraHandlers }, audit, log, intervalMs });
  try { stateStore.publishHandoff({ ready: !worker.problem, problem: worker.problem || null }, { env }); } catch { /* Status darf den Agenten nicht stoppen. */ }
  return worker;
}

module.exports = { start, keyHandlers, gatewayHandlers, publish, defaultAudit };
