'use strict';

/**
 * decisionsApi.js – HTTP-Schicht des Freigabe-Workflows (Etappe 4).
 *
 * Lesen (jede angemeldete Rolle):
 *   GET  /api/v1/decisions                              Liste
 *   GET  /api/v1/decisions/:id                          Einzelne Entscheidung
 *   GET  /api/v1/decisions/incidents/:id/suggestions    Vorschlag zu einem Incident (erzeugt nichts)
 * Schreiben (nur Admin, nur AUTH_MODE=session, CSRF/Origin durch den globalen
 * csrfGate, RBAC durch rbacGate und hier erneut, Readonly -> 403):
 *   POST /api/v1/decisions/preview          { kind, params:{ip}, ttlSeconds, incidentId?, analysisId?, source? }
 *   POST /api/v1/decisions/:id/approve      { confirmHash, password, mfa?, reason? }   Re-Auth Pflicht
 *   POST /api/v1/decisions/:id/reject
 *   POST /api/v1/decisions/:id/rollback     { password, mfa? }                         Re-Auth Pflicht
 *
 * Re-Auth: Passwort und – falls aktiv – MFA (mit Replay-Schutz) gehoeren zum
 * Freigabe-Klick selbst; kein Zeitfenster. 5 Fehlversuche je Sitzung -> 15 min
 * gesperrt. Passwort/MFA werden nie gespeichert, geloggt oder auditiert.
 */

const crypto = require('crypto');
const decisionsLib = require('./decisions');
const protectedTargets = require('./protectedTargets');

const REAUTH_MAX_FAILURES = 5;
const REAUTH_LOCK_MS = 15 * 60 * 1000;

function mount(app, { authMode, identity, audit = () => {}, logLoginFailure = () => {}, env = process.env, now = () => Date.now(), decisions = null } = {}) {
  const sessionMode = authMode === 'session';
  const svc = decisions || decisionsLib.create({ audit, env, now });
  const failures = new Map(); // sha256(sessionId) -> { count, lockUntil }
  const sid = (req) => (req._svSessionId ? crypto.createHash('sha256').update(String(req._svSessionId)).digest('hex') : null);
  const user = (req) => (req.user && typeof req.user.username === 'string' ? req.user.username : null);
  const body = (req) => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {});
  const auditEvt = (type, extra) => { try { audit({ source: 'decisions', type, severity: 'info', confidence: 1, evidence: extra, recommendedActions: [] }); } catch { /* egal */ } };

  function management(req) {
    if (!sessionMode) return { allowed: false, reason: 'decisions-require-session-mode' };
    if (!req.user || req.user.role !== 'admin') return { allowed: false, reason: 'admin-required' };
    if (String(env.SERVNIX_DB_READONLY || '') === '1') return { allowed: false, reason: 'read-only' };
    return { allowed: true, reason: null };
  }
  function guard(req, res) {
    const m = management(req);
    if (!m.allowed) { res.status(403).json({ error: m.reason }); return false; }
    return true;
  }

  /** Re-Auth als Teil des Klicks. true = bestanden; sonst ist die Antwort gesendet. */
  function reauth(req, res, b, purpose) {
    const k = sid(req);
    const username = user(req);
    if (!k || !username || !identity) { res.status(403).json({ error: 'session-required' }); return false; }
    const f = failures.get(k) || { count: 0, lockUntil: 0 };
    if (f.lockUntil > now()) { res.status(429).json({ error: 'reauth-locked', retryAfterSeconds: Math.ceil((f.lockUntil - now()) / 1000) }); return false; }
    const password = typeof b.password === 'string' ? b.password : '';
    const mfa = typeof b.mfa === 'string' ? b.mfa.trim() : '';
    const fail = (reason) => {
      f.count += 1;
      if (f.count >= REAUTH_MAX_FAILURES) { f.lockUntil = now() + REAUTH_LOCK_MS; f.count = 0; }
      failures.set(k, f);
      try { logLoginFailure(req, { user: username, userKnown: true, reason }); } catch { /* egal */ }
      auditEvt('decision-reauth-failure', [`user=${username}`, `purpose=${purpose}`, `reason=${reason}`]);
      const error = { mfa: 'mfa-invalid', 'mfa-replay': 'mfa-replay', 'mfa-locked': 'mfa-locked' }[reason] || 'reauth-failed';
      res.status(reason === 'mfa-locked' ? 429 : 401).json({ error });
      return false;
    };
    let v;
    try { v = identity.verifyPassword(username, password); } catch { v = { ok: false }; }
    if (!v || !v.ok) return fail('password');
    if (v.mfaRequired) {
      // MFA aktiv, aber kein Code: Freigabe verweigert (403), kein Fehlversuch.
      if (!mfa) { res.status(403).json({ error: 'mfa-required' }); return false; }
      let m;
      try { m = identity.checkMfa(username, mfa); } catch { m = { ok: false, reason: 'invalid' }; }
      if (!m || !m.ok) return fail(m && m.reason === 'replay' ? 'mfa-replay' : m && m.reason === 'locked' ? 'mfa-locked' : 'mfa');
    }
    failures.delete(k);
    return true;
  }

  const send = (res, fn, okStatus = 200) => Promise.resolve().then(fn).then((r) => res.status(okStatus).json(r)).catch((e) => {
    if (e instanceof decisionsLib.DecisionError) return res.status(e.status).json({ error: e.code, detail: e.detail || undefined });
    console.error('decisions:', e && e.message);
    return res.status(500).json({ error: 'decisions-unavailable' });
  });

  /* ---------------------------------------------------------------- Lesen */

  app.get('/api/v1/decisions', (req, res) => send(res, () => ({
    decisions: svc.list(Number(req.query.limit) || 50),
    management: management(req),
    executableKinds: [...decisionsLib.EXECUTABLE],
    notOffered: decisionsLib.NOT_OFFERED,
    ttl: { min: decisionsLib.TTL_MIN, max: decisionsLib.TTL_MAX, default: decisionsLib.TTL_DEFAULT },
    approvalWindowSeconds: decisionsLib.APPROVAL_WINDOW_MS / 1000,
    protectedPorts: protectedTargets.checkPort(22, env).list,
  })));

  app.get('/api/v1/decisions/incidents/:incidentId/suggestions', (req, res) => send(res, () => svc.suggestions(req.params.incidentId)));

  app.get('/api/v1/decisions/:id', (req, res) => send(res, () => svc.get(req.params.id)));

  /* ---------------------------------------------------------------- Schreiben */

  app.post('/api/v1/decisions/preview', (req, res) => {
    if (!guard(req, res)) return;
    const b = body(req);
    const unknown = Object.keys(b).filter((k) => !['kind', 'params', 'ttlSeconds', 'incidentId', 'analysisId', 'source'].includes(k));
    if (unknown.length) return res.status(400).json({ error: 'unknown-field', fields: unknown.slice(0, 10) });
    const params = b.params && typeof b.params === 'object' && !Array.isArray(b.params) ? b.params : {};
    send(res, () => svc.propose({
      kind: b.kind, params, ttlSeconds: b.ttlSeconds, source: b.source || 'manual',
      incidentId: b.incidentId ?? null, analysisId: b.analysisId ?? null,
      requestedBy: user(req), adminIps: protectedTargets.adminIpsOf(req),
    }), 201);
  });

  app.post('/api/v1/decisions/:id/approve', (req, res) => {
    if (!guard(req, res)) return;
    const b = body(req);
    if (b.approve !== true) return res.status(400).json({ error: 'explicit-approval-required' });
    if (!reauth(req, res, b, 'approve')) return;
    send(res, () => svc.approve(req.params.id, { user: user(req), confirmHash: b.confirmHash, reason: typeof b.reason === 'string' ? b.reason : '', adminIps: protectedTargets.adminIpsOf(req) }));
  });

  app.post('/api/v1/decisions/:id/reject', (req, res) => {
    if (!guard(req, res)) return;
    send(res, () => svc.reject(req.params.id, { user: user(req) }));
  });

  app.post('/api/v1/decisions/:id/rollback', (req, res) => {
    if (!guard(req, res)) return;
    if (!reauth(req, res, body(req), 'rollback')) return;
    send(res, () => svc.rollback(req.params.id, { user: user(req) }));
  });

  return { service: svc, management, guard, reauth, user };
}

module.exports = { mount, REAUTH_MAX_FAILURES, REAUTH_LOCK_MS };
