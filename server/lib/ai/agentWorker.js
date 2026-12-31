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
const stateStore = require('./stateStore');
const handoff = require('./handoff');

function defaultAudit(evt) {
  try {
    require('../events').record({ source: 'ai', severity: 'info', type: evt.type, evidence: evt.evidence });
  } catch { /* Audit-Fehler stoppen nichts */ }
}

function publish(env) {
  try { stateStore.publishKeys(secretStore.allStatus({ env }), { env }); } catch { /* egal */ }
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

/** Im Agenten starten. extraHandlers: z. B. Verbindungstest (Gateway). */
function start({ env = process.env, extraHandlers = {}, log = console.log, audit = defaultAudit, intervalMs } = {}) {
  publish(env);
  return handoff.start({ env, handlers: { ...keyHandlers({ env }), ...extraHandlers }, audit, log, intervalMs });
}

module.exports = { start, keyHandlers, publish, defaultAudit };
