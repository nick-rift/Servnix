'use strict';

/**
 * ai/dashboardApi.js – Dashboard-API fuer die Seite "AI Providers".
 *
 * Lesen (jede angemeldete Rolle):  GET  /api/v1/ai/status
 *                                  GET  /api/v1/ai/requests/:id
 * Aendern (nur Admin, nur AUTH_MODE=session, CSRF/Origin durch den globalen
 * csrfGate, RBAC durch rbacGate, plus hier: Re-Auth mit Passwort und – falls
 * aktiv – MFA, gueltig 5 Minuten fuer genau diese Sitzung):
 *   POST   /api/v1/ai/reauth                    { password, mfa? }
 *   PUT    /api/v1/ai/settings                  { enabled, activeProvider, privacyMode, Limits … }
 *   PUT    /api/v1/ai/providers/:id             { model, baseUrl, priceInputPerMTok, priceOutputPerMTok, apiKey? }
 *   DELETE /api/v1/ai/providers/:id
 *   POST   /api/v1/ai/providers/:id/test        -> 202 { requestId }
 *   POST   /api/v1/ai/providers/:id/models      -> 202 { requestId }
 *   POST   /api/v1/ai/copilot/incidents/:id/analyze -> 202 { requestId } (nur Admin, keine Re-Auth)
 * Copilot lesen (jede Rolle): GET /api/v1/ai/copilot/analyses, GET /api/v1/ai/copilot/incidents/:id
 *
 * API-Keys: nur write-only. Das Feld apiKey wird sofort an den Agenten
 * uebergeben (ai/handoff.js) und nie gespeichert, geloggt, auditiert oder
 * zurueckgegeben. Antworten enthalten nur "configured"/"pending".
 * Dieses Modul bindet den Secret-Store und das Gateway NICHT ein.
 */

const crypto = require('crypto');
const configStore = require('./configStore');
const aiStatus = require('./aiStatus');
const handoff = require('./handoff');
const urlGuard = require('./urlGuard');
const chatgptOAuth = require('./chatgptOAuth');

const PROVIDER_IDS = ['openai', 'anthropic', 'google-gemini', 'ollama', 'openai-compatible'];
const KEY_PROVIDERS = new Set(['openai', 'anthropic', 'google-gemini', 'openai-compatible']);
const KEY_RE = /^[\x21-\x7e]{8,512}$/;
const ID_RE = /^[a-f0-9]{32}$/;
const INCIDENT_ID_RE = /^[A-Za-z0-9_-]{1,100}$/;
const ELEVATION_MS = 5 * 60 * 1000;
const REAUTH_MAX_FAILURES = 5;
const REAUTH_LOCK_MS = 15 * 60 * 1000;
const PROVIDER_FIELDS = new Set(['model', 'baseUrl', 'priceInputPerMTok', 'priceOutputPerMTok', 'apiKey']);
const SETTINGS_FIELDS = new Set(['enabled', 'activeProvider', 'privacyMode', 'scheduledAnalysis', 'analysisIntervalMinutes', 'maxTokensPerRequest', 'dailyTokenLimit', 'maxRequestsPerHour', 'timeoutSeconds', 'maxRetries', 'monthlyCostLimit']);

function mount(app, { authMode, identity, audit = () => {}, logLoginFailure = () => {}, env = process.env, now = () => Date.now() } = {}) {
  const sessionMode = authMode === 'session';
  const elevations = new Map(); // sha256(sessionId) -> expiresAt
  const failures = new Map();   // sha256(sessionId) -> { count, lockUntil }
  const sid = (req) => (req._svSessionId ? crypto.createHash('sha256').update(String(req._svSessionId)).digest('hex') : null);
  const locked = () => String(env.AI_MANAGEMENT_LOCKED || '').toLowerCase() === 'true';
  const user = (req) => (req.user && typeof req.user.username === 'string' ? req.user.username : null);
  const auditEvt = (type, provider, action) => { try { audit({ source: 'dashboard', type, severity: 'info', evidence: [`provider=${provider || 'none'}`, `action=${action}`] }); } catch { /* egal */ } };

  function management(req) {
    if (!sessionMode) return { allowed: false, reason: 'ai-management-requires-session-mode' };
    if (locked()) return { allowed: false, reason: 'ai-management-locked' };
    if (!req.user || req.user.role !== 'admin') return { allowed: false, reason: 'admin-required' };
    if (String(env.SERVNIX_DB_READONLY || '') === '1') return { allowed: false, reason: 'read-only' };
    return { allowed: true, reason: null };
  }

  function guard(req, res, { elevated = true } = {}) {
    const m = management(req);
    if (!m.allowed) { res.status(403).json({ error: m.reason }); return false; }
    if (elevated) {
      const k = sid(req);
      const exp = k ? elevations.get(k) : null;
      if (!exp || exp < now()) { if (k) elevations.delete(k); res.status(401).json({ error: 'reauth-required' }); return false; }
    }
    return true;
  }

  const providerOf = (req, res) => {
    const id = String(req.params.id || '');
    if (!PROVIDER_IDS.includes(id)) { res.status(404).json({ error: 'unknown-provider' }); return null; }
    return id;
  };

  const statusFor = (req) => ({ ...aiStatus.compute({ env }), management: management(req), reauthValidUntil: (() => { const e = sid(req) && elevations.get(sid(req)); return e && e > now() ? new Date(e).toISOString() : null; })() });

  /* ---------------------------------------------------------------- Lesen */

  app.get('/api/v1/ai/status', (req, res) => {
    try { res.json(statusFor(req)); } catch { res.status(500).json({ error: 'status-unavailable' }); }
  });

  app.post('/api/v1/ai/connect/openai/start', (req, res) => {
    if (!guard(req, res)) return;
    try {
      const started = chatgptOAuth.start({ env, sessionKey: sid(req) });
      auditEvt('ai-oauth-start', 'openai', 'connect');
      res.json(started);
    } catch (e) {
      res.status(400).json({ error: e && e.code ? e.code : 'oauth-start-failed' });
    }
  });

  // OpenAI requires an exact loopback callback URI ending in /auth/callback.
  // The route is still protected by the dashboard session and the one-time
  // state stored by chatgptOAuth.
  app.get('/auth/callback', async (req, res) => {
    if (!guard(req, res, { elevated: false })) return;
    try {
      await chatgptOAuth.complete(req.query || {}, { env, sessionKey: sid(req) });
      auditEvt('ai-oauth-connected', 'openai', 'connect');
      res.redirect('/?ai_connect=success#aiSection');
    } catch (e) {
      const code = String((e && e.code) || 'oauth-failed').replace(/[^a-z0-9:._-]/gi, '').slice(0, 80) || 'oauth-failed';
      auditEvt('ai-oauth-failed', 'openai', code);
      res.redirect('/?ai_connect=error&code=' + encodeURIComponent(code) + '#aiSection');
    }
  });

  app.post('/api/v1/ai/connect/openai/disconnect', async (req, res) => {
    if (!guard(req, res)) return;
    try {
      const result = await chatgptOAuth.disconnect({ env });
      if (!result.ok) return res.status(503).json({ error: result.reason || 'oauth-disconnect-failed' });
      auditEvt('ai-oauth-disconnected', 'openai', 'disconnect');
      res.json({ ok: true, removed: result.removed === true, status: statusFor(req) });
    } catch (e) {
      res.status(503).json({ error: e && e.code ? e.code : 'oauth-disconnect-failed' });
    }
  });

  app.get('/api/v1/ai/requests/:id', (req, res) => {
    if (!ID_RE.test(String(req.params.id))) return res.status(400).json({ error: 'invalid-request-id' });
    const r = handoff.result(req.params.id, { env });
    res.json(r.state === 'done' ? { state: 'done', result: sanitizeResult(r.result) } : { state: r.state });
  });

  /* ---------------------------------------------------------------- Re-Auth */

  app.post('/api/v1/ai/reauth', (req, res) => {
    if (!guard(req, res, { elevated: false })) return;
    const k = sid(req);
    const username = user(req);
    if (!k || !username || !identity) return res.status(403).json({ error: 'session-required' });
    const f = failures.get(k) || { count: 0, lockUntil: 0 };
    if (f.lockUntil > now()) return res.status(429).json({ error: 'reauth-locked', retryAfterSeconds: Math.ceil((f.lockUntil - now()) / 1000) });
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const password = typeof body.password === 'string' ? body.password : '';
    const mfa = typeof body.mfa === 'string' ? body.mfa.trim() : '';
    const fail = (reason) => {
      f.count += 1;
      if (f.count >= REAUTH_MAX_FAILURES) { f.lockUntil = now() + REAUTH_LOCK_MS; f.count = 0; }
      failures.set(k, f);
      try { logLoginFailure(req, { user: username, userKnown: true, reason }); } catch { /* egal */ }
      auditEvt('ai-reauth-failure', null, reason);
      const error = { mfa: 'mfa-invalid', 'mfa-replay': 'mfa-replay', 'mfa-locked': 'mfa-locked' }[reason] || 'reauth-failed';
      return res.status(reason === 'mfa-locked' ? 429 : 401).json({ error });
    };
    let v;
    try { v = identity.verifyPassword(username, password); } catch { v = { ok: false }; }
    if (!v || !v.ok) return fail('password');
    if (v.mfaRequired) {
      if (!mfa) return res.status(401).json({ error: 'mfa-required' });
      let m = { ok: false, reason: 'invalid' };
      try { m = typeof identity.checkMfa === 'function' ? identity.checkMfa(username, mfa) : { ok: identity.verifyMfa(username, mfa), reason: 'invalid' }; } catch { m = { ok: false, reason: 'invalid' }; }
      if (!m.ok) return fail(m.reason === 'replay' ? 'mfa-replay' : m.reason === 'locked' ? 'mfa-locked' : 'mfa');
    }
    failures.delete(k);
    const exp = now() + ELEVATION_MS;
    elevations.set(k, exp);
    auditEvt('ai-reauth', null, 'reauth');
    res.json({ ok: true, validUntil: new Date(exp).toISOString(), mfaUsed: !!v.mfaRequired });
  });

  /* ---------------------------------------------------------------- Aendern */

  app.put('/api/v1/ai/settings', (req, res) => {
    if (!guard(req, res)) return;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const unknown = Object.keys(body).filter((k) => !SETTINGS_FIELDS.has(k));
    if (unknown.length) return res.status(400).json({ error: 'unknown-field', fields: unknown.slice(0, 10) });
    try {
      configStore.applySettings(body, { env });
    } catch (e) {
      return res.status(400).json({ error: e.code || 'invalid', field: e.field || null });
    }
    auditEvt('ai-settings-update', body.activeProvider === undefined ? null : body.activeProvider, 'update-settings');
    res.json(statusFor(req));
  });

  app.put('/api/v1/ai/providers/:id', async (req, res) => {
    if (!guard(req, res)) return;
    const id = providerOf(req, res); if (!id) return;
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const unknown = Object.keys(body).filter((k) => !PROVIDER_FIELDS.has(k));
    if (unknown.length) return res.status(400).json({ error: 'unknown-field', fields: unknown.slice(0, 10) });
    const apiKey = typeof body.apiKey === 'string' ? body.apiKey.trim() : '';
    if (body.apiKey !== undefined && typeof body.apiKey !== 'string') return res.status(400).json({ error: 'invalid-key-format' });
    if (apiKey && !KEY_PROVIDERS.has(id)) return res.status(400).json({ error: 'no-key-for-provider' });
    if (apiKey && !KEY_RE.test(apiKey)) return res.status(400).json({ error: 'invalid-key-format' });
    if ('baseUrl' in body && body.baseUrl) {
      if (id !== 'openai-compatible') return res.status(400).json({ error: 'base-url-not-allowed' });
      let host = '';
      try { host = new URL(String(body.baseUrl)).hostname; } catch { return res.status(400).json({ error: 'url-not-allowed', reason: 'invalid-url' }); }
      const kind = host === '127.0.0.1' ? 'local-openai-compatible' : 'cloud';
      const chk = kind === 'cloud' ? await urlGuard.resolveAndCheck(String(body.baseUrl), { kind, env }) : urlGuard.checkUrl(String(body.baseUrl), { kind, env });
      if (!chk.ok) return res.status(400).json({ error: 'url-not-allowed', reason: chk.reason });
    }
    const patch = {};
    for (const k of ['model', 'baseUrl', 'priceInputPerMTok', 'priceOutputPerMTok']) if (k in body) patch[k] = body[k];
    try {
      if (Object.keys(patch).length || !configStore.load({ env }).providers[id]) configStore.upsertProvider(id, patch, { env });
    } catch (e) {
      return res.status(400).json({ error: e.code || 'invalid', field: e.field || null });
    }
    auditEvt('ai-provider-update', id, 'update-provider');
    let keyState = null;
    if (apiKey) {
      try {
        const { id: reqId } = handoff.submit({ action: 'set-key', provider: id, key: apiKey, requestedBy: user(req) }, { env });
        auditEvt('ai-key-submit', id, 'set-key');
        const r = await handoff.awaitResult(reqId, { env, timeoutMs: 8000 });
        keyState = r.state === 'done' ? (r.result && r.result.ok ? 'configured' : 'rejected') : 'pending';
      } catch (e) {
        return res.status(503).json({ error: e.code || 'agent-not-ready', provider: statusFor(req).providers[id] });
      }
    }
    res.json({ ok: true, key: keyState, provider: statusFor(req).providers[id] });
  });

  app.delete('/api/v1/ai/providers/:id', async (req, res) => {
    if (!guard(req, res)) return;
    const id = providerOf(req, res); if (!id) return;
    if (id === 'openai' && configStore.load({ env }).providers.openai && configStore.load({ env }).providers.openai.authMode === 'chatgpt-plan') {
      const disconnected = await chatgptOAuth.disconnect({ env });
      if (!disconnected.ok) return res.status(503).json({ error: disconnected.reason || 'oauth-disconnect-failed' });
    }
    try { configStore.removeProvider(id, { env }); } catch (e) { return res.status(400).json({ error: e.code || 'invalid' }); }
    auditEvt('ai-provider-remove', id, 'remove-provider');
    let keyState = null;
    if (KEY_PROVIDERS.has(id)) {
      try {
        const { id: reqId } = handoff.submit({ action: 'remove-key', provider: id, requestedBy: user(req) }, { env });
        const r = await handoff.awaitResult(reqId, { env, timeoutMs: 8000 });
        keyState = r.state === 'done' ? (r.result && r.result.ok ? 'removed' : 'rejected') : 'pending';
      } catch (e) { keyState = e.code || 'agent-not-ready'; }
    }
    res.json({ ok: true, key: keyState, status: statusFor(req) });
  });

  const async202 = (action) => (req, res) => {
    if (!guard(req, res, { elevated: false })) return;
    const id = providerOf(req, res); if (!id) return;
    try {
      const { id: reqId } = handoff.submit({ action, provider: id, requestedBy: user(req) }, { env });
      auditEvt(action === 'test' ? 'ai-provider-test' : 'ai-provider-models', id, action);
      res.status(202).json({ requestId: reqId });
    } catch (e) {
      res.status(503).json({ error: e.code || 'agent-not-ready' });
    }
  };
  /* ---------------------------------------------------------------- Servnix Copilot (nur lesend) */

  app.get('/api/v1/ai/copilot/analyses', (req, res) => {
    try {
      const db = require('../db').get();
      const limit = Math.min(Math.max(1, Number(req.query && req.query.limit) || 20), 100);
      res.json({ analyses: db.listCopilotAnalyses({ limit }) });
    } catch { res.status(500).json({ error: 'copilot-unavailable' }); }
  });

  app.get('/api/v1/ai/copilot/incidents/:id', (req, res) => {
    const id = String(req.params.id || '');
    if (!INCIDENT_ID_RE.test(id)) return res.status(400).json({ error: 'invalid-incident-id' });
    try { res.json({ analysis: require('../db').get().latestCopilotAnalysis(id) }); } catch { res.status(500).json({ error: 'copilot-unavailable' }); }
  });

  app.post('/api/v1/ai/copilot/incidents/:id/analyze', (req, res) => {
    if (!guard(req, res, { elevated: false })) return;
    const id = String(req.params.id || '');
    if (!INCIDENT_ID_RE.test(id)) return res.status(400).json({ error: 'invalid-incident-id' });
    try {
      const { id: reqId } = handoff.submit({ action: 'copilot-analyze', incidentId: id, requestedBy: user(req) }, { env });
      auditEvt('ai-copilot-request', null, 'copilot-analyze');
      res.status(202).json({ requestId: reqId });
    } catch (e) {
      res.status(503).json({ error: e.code || 'agent-not-ready' });
    }
  });

  app.post('/api/v1/ai/providers/:id/test', async202('test'));
  app.post('/api/v1/ai/providers/:id/models', async202('list-models'));

  return { _elevations: elevations };
}

/** Ergebnis aus dem Agenten: nur bekannte Code-Felder weitergeben. */
function sanitizeResult(r) {
  const out = {};
  const code = (v) => (typeof v === 'string' ? v.replace(/[^a-z0-9:._-]/gi, '').slice(0, 80) : null);
  for (const k of ['action', 'provider', 'status', 'reason', 'model']) if (r && r[k] != null) out[k] = code(r[k]);
  if (r && typeof r.ok === 'boolean') out.ok = r.ok;
  for (const k of ['latencyMs', 'count']) if (r && Number.isFinite(r[k])) out[k] = r[k];
  if (r && typeof r.modelListed === 'boolean') out.modelListed = r.modelListed;
  if (r && typeof r.removed === 'boolean') out.removed = r.removed;
  return out;
}

module.exports = { mount, sanitizeResult, ELEVATION_MS };
