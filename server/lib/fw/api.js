'use strict';
/**
 * fw/api.js – Dashboard-API der Firewall-Vorpruefung.
 *
 * Lesen (jede angemeldete Rolle):
 *   GET  /api/v1/firewall/preflight          letzter Snapshot des Agenten
 * Schreiben (nur Admin im Session-Modus, CSRF/RBAC global und hier erneut):
 *   POST /api/v1/firewall/preflight/refresh  Agent prueft neu (nur lesend)
 *   POST /api/v1/firewall/proposal/apply     { hash, approve:true, password, mfa? }  Re-Auth Pflicht;
 *                                            Agent wendet mit 120 s Bestaetigungsfrist an
 *   POST /api/v1/firewall/confirm            { token }   neue Regeln behalten
 *   POST /api/v1/firewall/rollback           { password, mfa? }  Re-Auth Pflicht
 *
 * Das Dashboard wendet selbst nichts an: Es legt nur gepruefte Auftraege in die
 * Warteschlange des Agenten, der vor jeder Aenderung erneut die Vorpruefung macht.
 */

const preflightStatus = require('./preflightStatus');

const LOCKDOWN_ACK = 'public-services-unavailable';

/**
 * Lockdown nur mit ausdruecklicher Bestaetigung. Ohne: 428 mit Warnung und den erkannten
 * oeffentlichen Diensten. true = bestaetigt, sonst ist die Antwort gesendet.
 */
function lockdownGate(req, res, { allowlist = [], snapshot = preflightStatus.read() } = {}) {
  const b = req.body && typeof req.body === 'object' ? req.body : {};
  if (b.confirm === true && b.acknowledge === LOCKDOWN_ACK) return true;
  const publicServices = snapshot && !snapshot.stale
    ? snapshot.endpoints.filter((e) => e.exposure === 'public').map((e) => ({ proto: e.proto, port: e.port, label: e.label }))
    : null;
  res.status(428).json({
    error: 'Bestaetigung erforderlich', needsConfirmation: true, acknowledge: LOCKDOWN_ACK,
    warning: 'Im Lockdown erhaelt nur die Allowlist Zugriff. Oeffentliche Dienste (Website, Mail, DNS, WireGuard, Docker-Ports) sind fuer alle anderen NICHT erreichbar. Servnix verspricht nicht, dass sie erreichbar bleiben.',
    allowlist, publicServices,
  });
  return false;
}

function mount(app, { decisionsApi, run, audit = () => {} } = {}) {
  if (!decisionsApi || typeof decisionsApi.reauth !== 'function') throw new Error('fw/api: decisionsApi mit reauth erforderlich');
  const body = (req) => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {});
  const evt = (type, req, extra = []) => { try { audit({ source: 'firewall', type, severity: 'info', confidence: 1, evidence: [`user=${decisionsApi.user(req)}`, ...extra], recommendedActions: [] }); } catch { /* egal */ } };

  app.get('/api/v1/firewall/preflight', (req, res) => {
    const snap = preflightStatus.read();
    // Das Bestaetigungs-Token bleibt serverseitig (confirm liest es selbst aus dem Snapshot).
    if (snap && snap.pendingConfirm) snap.pendingConfirm = { deadline: snap.pendingConfirm.deadline };
    res.json({ snapshot: snap, management: decisionsApi.management(req) });
  });

  app.post('/api/v1/firewall/preflight/refresh', async (req, res) => {
    if (!decisionsApi.guard(req, res)) return;
    const r = await run('preflight');
    res.status(r.ok ? 200 : 502).json({ ok: !!r.ok, snapshot: preflightStatus.read(), error: r.ok ? undefined : (r.error || r.stderr || 'Agent nicht erreichbar') });
  });

  app.post('/api/v1/firewall/proposal/apply', async (req, res) => {
    if (!decisionsApi.guard(req, res)) return;
    const b = body(req);
    if (b.approve !== true) return res.status(400).json({ error: 'explicit-approval-required' });
    if (!/^[0-9a-f]{16}$/.test(String(b.hash || ''))) return res.status(400).json({ error: 'invalid-hash' });
    const snap = preflightStatus.read();
    if (!snap || !snap.proposal || snap.proposal.hash !== b.hash) return res.status(409).json({ error: 'proposal-changed', detail: 'Der Vorschlag ist nicht mehr aktuell. Bitte neu pruefen.' });
    if (!decisionsApi.reauth(req, res, b, 'firewall-proposal')) return;
    evt('firewall-proposal-approved', req, [`hash=${b.hash}`]);
    const r = await run('apply-proposal', b.hash);
    const after = preflightStatus.read();
    res.status(r.ok ? 200 : 409).json({ ok: !!r.ok, output: String(r.stdout || r.error || r.stderr || '').slice(0, 4000), pendingConfirm: after && after.pendingConfirm ? { deadline: after.pendingConfirm.deadline } : null });
  });

  app.post('/api/v1/firewall/confirm', async (req, res) => {
    if (!decisionsApi.guard(req, res)) return;
    const snap = preflightStatus.read();
    const token = snap && snap.pendingConfirm ? snap.pendingConfirm.token : null;
    if (!token) return res.status(409).json({ error: 'nothing-to-confirm' });
    evt('firewall-confirm', req);
    const r = await run('confirm', token);
    res.status(r.ok ? 200 : 409).json({ ok: !!r.ok, output: String(r.stdout || r.error || '').slice(0, 2000) });
  });

  app.post('/api/v1/firewall/rollback', async (req, res) => {
    if (!decisionsApi.guard(req, res)) return;
    if (!decisionsApi.reauth(req, res, body(req), 'firewall-rollback')) return;
    evt('firewall-rollback', req);
    const r = await run('rollback');
    res.status(r.ok ? 200 : 409).json({ ok: !!r.ok, output: String(r.stdout || r.error || r.stderr || '').slice(0, 2000) });
  });
}

module.exports = { mount, lockdownGate, LOCKDOWN_ACK };
