'use strict';

/**
 * Safe dashboard command palette.
 *
 * This is deliberately a catalog, not a shell. Every command has a fixed
 * server-side meaning, a strict parameter schema and (for changes) the same
 * admin/password/MFA gate as the decisions API. The root agent remains the
 * only component that can execute firewall changes.
 */

const fwConfig = require('./fw/config');

const COMMANDS = Object.freeze([
  { id: 'firewall-status', kind: 'read', labelKey: 'cmdFirewallStatus', descriptionKey: 'cmdFirewallStatusDesc', requiresAdmin: false, requiresReauth: false },
  { id: 'firewall-preflight', kind: 'read', labelKey: 'cmdFirewallPreflight', descriptionKey: 'cmdFirewallPreflightDesc', requiresAdmin: true, requiresReauth: false },
  { id: 'firewall-public-add', kind: 'mutation', labelKey: 'cmdFirewallPublicAdd', descriptionKey: 'cmdFirewallPublicAddDesc', requiresAdmin: true, requiresReauth: true, fields: ['proto', 'port'] },
  { id: 'firewall-public-remove', kind: 'mutation', labelKey: 'cmdFirewallPublicRemove', descriptionKey: 'cmdFirewallPublicRemoveDesc', requiresAdmin: true, requiresReauth: true, fields: ['proto', 'port'] },
  { id: 'firewall-internal-add', kind: 'mutation', labelKey: 'cmdFirewallInternalAdd', descriptionKey: 'cmdFirewallInternalAddDesc', requiresAdmin: true, requiresReauth: true, fields: ['proto', 'port', 'network'] },
  { id: 'firewall-internal-remove', kind: 'mutation', labelKey: 'cmdFirewallInternalRemove', descriptionKey: 'cmdFirewallInternalRemoveDesc', requiresAdmin: true, requiresReauth: true, fields: ['proto', 'port', 'network'] },
  { id: 'firewall-install', kind: 'mutation', labelKey: 'cmdFirewallInstall', descriptionKey: 'cmdFirewallInstallDesc', requiresAdmin: true, requiresReauth: true, fields: [] },
  { id: 'firewall-enable', kind: 'mutation', labelKey: 'cmdFirewallEnable', descriptionKey: 'cmdFirewallEnableDesc', requiresAdmin: true, requiresReauth: true, fields: [] },
  { id: 'firewall-disable', kind: 'mutation', labelKey: 'cmdFirewallDisable', descriptionKey: 'cmdFirewallDisableDesc', requiresAdmin: true, requiresReauth: true, fields: [] },
  { id: 'honeypot-enable', kind: 'mutation', labelKey: 'cmdHoneypotEnable', descriptionKey: 'cmdHoneypotEnableDesc', requiresAdmin: true, requiresReauth: true, fields: ['port'] },
  { id: 'honeypot-disable', kind: 'mutation', labelKey: 'cmdHoneypotDisable', descriptionKey: 'cmdHoneypotDisableDesc', requiresAdmin: true, requiresReauth: true, fields: [] },
]);

const byId = new Map(COMMANDS.map((c) => [c.id, c]));

function bad(message) { return { ok: false, error: message }; }

function cleanBody(req) {
  return req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
}

function validateParams(command, raw) {
  const p = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const allowed = new Set(command.fields || []);
  const unknown = Object.keys(p).filter((k) => !allowed.has(k));
  if (unknown.length) return bad(`Unbekannte Parameter: ${unknown.join(', ')}`);
  if (!command.fields || command.fields.length === 0) return { ok: true, params: {} };
  const out = {};
  if (allowed.has('proto')) {
    out.proto = p.proto === 'udp' ? 'udp' : p.proto === 'tcp' ? 'tcp' : null;
    if (!out.proto) return bad('Protokoll muss tcp oder udp sein');
  }
  if (allowed.has('port')) {
    out.port = Number(p.port);
    if (!Number.isInteger(out.port) || !fwConfig.isPort(out.port)) return bad('Port muss eine Zahl von 1 bis 65535 sein');
  }
  if (allowed.has('network')) {
    let network;
    try { network = fwConfig.parseInternalCidr(String(p.network || ''), 'network').cidr; }
    catch (e) { return bad(e.message); }
    out.network = network;
  }
  return { ok: true, params: out };
}

function resultView(r) {
  return {
    ok: !!(r && r.ok),
    via: r && r.via,
    status: r && r.status,
    output: String((r && (r.stdout || r.error || r.stderr)) || '').slice(0, 4000),
  };
}

function mount(app, { decisionsApi, run, audit = () => {} } = {}) {
  if (!decisionsApi || typeof decisionsApi.guard !== 'function' || typeof decisionsApi.reauth !== 'function') {
    throw new Error('command-center: decisionsApi erforderlich');
  }
  if (typeof run !== 'function') throw new Error('command-center: run erforderlich');

  app.get('/api/v1/command-center/catalog', (req, res) => {
    res.json({ commands: COMMANDS, management: decisionsApi.management(req) });
  });

  app.post('/api/v1/command-center/execute', async (req, res) => {
    const b = cleanBody(req);
    const allowedBody = new Set(['command', 'params', 'approve', 'password', 'mfa']);
    const unknown = Object.keys(b).filter((k) => !allowedBody.has(k));
    if (unknown.length) return res.status(400).json({ error: 'unknown-field', fields: unknown.slice(0, 10) });
    const command = byId.get(String(b.command || ''));
    if (!command) return res.status(400).json({ error: 'unknown-command' });
    if (command.requiresAdmin && !decisionsApi.guard(req, res)) return;
    const params = validateParams(command, b.params);
    if (!params.ok) return res.status(400).json({ error: 'invalid-parameters', detail: params.error });
    if (command.kind === 'mutation') {
      if (b.approve !== true) return res.status(400).json({ error: 'explicit-approval-required' });
      if (!decisionsApi.reauth(req, res, b, `command-center:${command.id}`)) return;
    }

    let action;
    let arg;
    const p = params.params;
    switch (command.id) {
      case 'firewall-status': action = 'status'; break;
      case 'firewall-preflight': action = 'preflight'; break;
      case 'firewall-public-add': action = p.proto === 'udp' ? 'allow-udp-port' : 'allow-port'; arg = p.port; break;
      case 'firewall-public-remove': action = p.proto === 'udp' ? 'block-udp-port' : 'block-port'; arg = p.port; break;
      case 'firewall-internal-add': action = 'allow-internal'; arg = [p.proto, p.port, p.network]; break;
      case 'firewall-internal-remove': action = 'block-internal'; arg = [p.proto, p.port, p.network]; break;
      case 'firewall-install': action = 'install'; break;
      case 'firewall-enable': action = 'enable'; break;
      case 'firewall-disable': action = 'disable'; break;
      case 'honeypot-enable': action = 'honeypot-enable'; arg = p.port; break;
      case 'honeypot-disable': action = 'honeypot-disable'; break;
      default: return res.status(400).json({ error: 'unknown-command' });
    }
    let r;
    try { r = await run(action, arg); }
    catch (e) { return res.status(502).json({ error: 'command-unavailable', detail: String(e && e.message || e).slice(0, 300) }); }
    try { audit({ source: 'dashboard', type: `command-center:${command.id}`, severity: r && r.ok ? 'info' : 'medium', evidence: [`user=${decisionsApi.user(req)}`, `status=${r && r.ok ? 'success' : 'failed'}`], recommendedActions: [] }); } catch { /* Audit darf die Antwort nie verhindern */ }
    const view = resultView(r);
    return res.status(view.ok ? 200 : 409).json(view);
  });
}

module.exports = { COMMANDS, mount, validateParams };
