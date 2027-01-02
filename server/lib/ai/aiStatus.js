'use strict';

/**
 * ai/aiStatus.js – ehrlicher KI-Status fuer das Dashboard. Enthaelt NIE einen
 * Key (liest nur ai-config.json, ai-state.json und Nutzungs-Metadaten).
 *
 * Ein Modell gilt nur als "available", wenn ein echter Verbindungstest mit
 * GENAU dieser Kombination aus Provider, Modell, Base-URL und Key-Version
 * erfolgreich war. Jede Aenderung macht den Status wieder "untested".
 * mode = 'ai' nur bei: enabled, kein Not-Aus, aktiver Provider mit
 * erfolgreich getestetem Modell. Sonst 'rules-only' mit Begruendung.
 */

const configStore = require('./configStore');
const stateStore = require('./stateStore');
const usage = require('./usage');
const { ADAPTERS } = require('./providers');
const urlGuard = require('./urlGuard');

const LABELS = { openai: 'OpenAI', anthropic: 'Anthropic (Claude)', 'google-gemini': 'Google Gemini', ollama: 'Ollama (lokal, 127.0.0.1)', 'openai-compatible': 'OpenAI-kompatibel (z. B. LM Studio, vLLM)' };
const KEY_PROVIDERS = ['openai', 'anthropic', 'google-gemini', 'openai-compatible'];

function localAllowed(id, prov, env) {
  if (id === 'ollama') return urlGuard.checkUrl(`http://127.0.0.1:${Number(env.AI_OLLAMA_PORT || 11434)}`, { kind: 'local-ollama', env });
  if (id === 'openai-compatible' && prov && prov.baseUrl) {
    let host = '';
    try { host = new URL(prov.baseUrl).hostname; } catch { return { ok: false, reason: 'invalid-url' }; }
    return urlGuard.checkUrl(prov.baseUrl, { kind: host === '127.0.0.1' ? 'local-openai-compatible' : 'cloud', env });
  }
  return { ok: true };
}

function compute({ env = process.env } = {}) {
  const cfg = configStore.load({ env });
  const state = stateStore.read({ env });
  const providers = {};
  for (const id of Object.keys(ADAPTERS)) {
    const prov = cfg.providers[id] || null;
    const target = ADAPTERS[id].target(prov, env);
    const authMode = prov && prov.authMode === 'chatgpt-plan' ? 'chatgpt-plan' : 'api-key';
    const os = state.oauth[id] || null;
    const needsKey = authMode === 'chatgpt-plan' ? false : (target.ok ? ADAPTERS[id].needsKey(target.kind) : KEY_PROVIDERS.includes(id) && id !== 'openai-compatible');
    const ks = state.keys[id] || null;
    const keyConfigured = authMode === 'chatgpt-plan' ? false : (KEY_PROVIDERS.includes(id) ? !!(ks && ks.configured) : false);
    const oauthConnected = authMode === 'chatgpt-plan' && !!(os && os.connected);
    const test = state.tests[id] || null;
    const marker = authMode === 'chatgpt-plan' ? ((os && os.version) || 'none') : ((ks && ks.version) || 'none');
    const fp = prov ? configStore.fingerprint(id, prov, marker) : null;
    const current = !!(test && fp && test.fingerprint === fp);
    const listed = state.models[id] && Array.isArray(state.models[id].ids) && prov && prov.model ? state.models[id].ids.includes(prov.model) : null;
    let modelStatus = 'untested';
    if (current && test.ok) modelStatus = 'available';
    else if (current && !test.ok) modelStatus = 'unavailable';
    else if (listed === false) modelStatus = 'unavailable';
    const allow = localAllowed(id, prov, env);
    providers[id] = {
      id, label: LABELS[id], customBaseUrl: id === 'openai-compatible', canListModels: true,
      configured: !!prov,
      model: prov ? prov.model : null,
      baseUrl: prov ? prov.baseUrl : null,
      priceInputPerMTok: prov ? prov.priceInputPerMTok : null,
      priceOutputPerMTok: prov ? prov.priceOutputPerMTok : null,
      needsKey,
      key: { configured: keyConfigured, source: ks ? ks.source : null, problem: ks ? ks.problem : null },
      auth: { mode: authMode, connected: oauthConnected, source: os ? os.source : null, email: os ? os.email : null, scopes: os && Array.isArray(os.scopes) ? os.scopes : [], expiresAt: os ? os.expiresAt : null, problem: os ? os.problem : null },
      target: target.ok ? { kind: target.kind, allowed: allow.ok, reason: allow.ok ? null : allow.reason } : { kind: null, allowed: false, reason: target.reason },
      test: test ? { at: test.at, ok: test.ok, status: test.status, reason: test.reason, latencyMs: test.latencyMs, current } : null,
      modelListed: listed,
      models: state.models[id] ? { at: state.models[id].at, ids: state.models[id].ids } : null,
      modelStatus,
    };
  }
  const reasons = [];
  if (cfg.forceDisabled) reasons.push('force-disabled');
  if (!cfg.enabled) reasons.push('disabled');
  if (!cfg.activeProvider) reasons.push('no-provider');
  const active = cfg.activeProvider ? providers[cfg.activeProvider] : null;
  if (active) {
    if (!active.model) reasons.push('model-missing');
    if (active.auth.mode === 'chatgpt-plan' && !active.auth.connected) reasons.push('chatgpt-login-required');
    if (active.auth.mode === 'chatgpt-plan' && active.auth.connected && !active.auth.scopes.includes('chatgpt.tokens.use.direct')) reasons.push('chatgpt-plan-not-authorized');
    if (active.needsKey && !active.key.configured) reasons.push('key-missing');
    if (!active.target.allowed) reasons.push(active.target.reason || 'target-not-allowed');
    if (active.modelStatus === 'untested') reasons.push('untested');
    if (active.modelStatus === 'unavailable') reasons.push('model-unavailable');
  }
  let usageSummary = null;
  try { usageSummary = usage.summary(cfg); } catch { usageSummary = null; }
  return {
    mode: reasons.length === 0 ? 'ai' : 'rules-only',
    reasons,
    enabled: cfg.enabled,
    forceDisabled: cfg.forceDisabled,
    managementLocked: String(env.AI_MANAGEMENT_LOCKED || '').toLowerCase() === 'true',
    activeProvider: cfg.activeProvider,
    privacyMode: cfg.privacyMode,
    settings: {
      analysisIntervalMinutes: cfg.analysisIntervalMinutes, maxTokensPerRequest: cfg.maxTokensPerRequest, dailyTokenLimit: cfg.dailyTokenLimit,
      maxRequestsPerHour: cfg.maxRequestsPerHour, timeoutSeconds: cfg.timeoutSeconds, maxRetries: cfg.maxRetries, monthlyCostLimit: cfg.monthlyCostLimit,
      scheduledAnalysis: cfg.scheduledAnalysis === true,
    },
    // Vom Agenten gemeldeter Zustand des Zeitplans (nur Codes/Zeiten/Zaehler).
    schedule: state.schedule || null,
    limitsRange: configStore.LIMITS,
    usage: usageSummary,
    configSource: cfg.source,
    configProblem: cfg.fileProblem || null,
    agent: state.agent,
    handoff: state.handoff,
    copilot: 'read-only', // Etappe 3: nur lesende Analyse auf Admin-Anforderung, nie Ausfuehrung
    providers,
  };
}

module.exports = { compute, LABELS };
