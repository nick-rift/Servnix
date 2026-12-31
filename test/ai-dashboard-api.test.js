'use strict';

/**
 * Dashboard-API "AI Providers" mit echtem Server (AUTH_MODE=session):
 * nur Admins, Re-Auth mit Passwort und MFA, CSRF/Origin, write-only Keys,
 * SSRF-Pruefung der Base-URL, Verbindungstest ueber den Agenten, Entfernen,
 * Basic-Modus/Sperre, keine Keys in Antworten/Dateien/Audit/Logs.
 * Ein Test-Agent im Testprozess verarbeitet die Uebergaben (Provider gemockt).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, before, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-api-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;
for (const k of Object.keys(process.env)) if (k.startsWith('AI_')) delete process.env[k];
const AGENT_ENV = { SERVNIX_DATA_DIR: DATA, SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, 'agent-secrets') };

const db = require('../server/lib/db');
const identity = require('../server/lib/identity');
const totp = require('../server/lib/totp');
const worker = require('../server/lib/ai/agentWorker');
const secretStore = require('../server/lib/ai/secretStore');
const { hashPassword } = require('../server/lib/auth');

const KEY = ['sk-proj', 'DASHBOARDAPITESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-');
const PORT = 47000 + (process.pid % 2000);
const BASE = `http://127.0.0.1:${PORT}`;
const children = []; const output = [];
let agent; let mfaSecret; let recovery;
const providerCalls = [];

function startServer(port, env) {
  const child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', SERVNIX_DATA_DIR: DATA, RATE_LIMIT_MAX_REQUESTS: '100000', DASHBOARD_MAX_LOGIN_FAILURES: '100000', TRUSTED_PROXIES: '', ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (d) => output.push(String(d))); child.stderr.on('data', (d) => output.push(String(d)));
  children.push(child);
  return child;
}
async function waitUp(base) {
  for (let i = 0; i < 100; i++) { try { await fetch(base + '/api/health'); return; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  throw new Error('Server nicht erreichbar');
}

/** Sitzung mit Cookie-Jar. */
function client(base = BASE) {
  const jar = {};
  const store = (res) => { for (const c of res.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('='); jar[kv.slice(0, i)] = kv.slice(i + 1); } };
  const cookie = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
  return {
    jar,
    async req(method, p, body, { csrf = true, origin = base } = {}) {
      const headers = { 'Content-Type': 'application/json', Cookie: cookie() };
      if (origin) headers.Origin = origin;
      if (csrf && jar.sv_csrf) headers['X-CSRF-Token'] = decodeURIComponent(jar.sv_csrf);
      const res = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      store(res);
      const text = await res.text();
      output.push(text);
      let json = null; try { json = JSON.parse(text); } catch { /* kein JSON */ }
      return { status: res.status, json, text };
    },
    async login(username, password, mfa) {
      const r = await this.req('POST', '/api/auth/login', { username, password, ...(mfa ? { mfa } : {}) }, { csrf: false });
      assert.strictEqual(r.status, 200, `Login ${username}: ${r.text}`);
      return this;
    },
  };
}

const mockRequest = async (o) => {
  providerCalls.push(o);
  if (o.url.endsWith('/models')) return { status: 200, body: JSON.stringify({ data: [{ id: 'gpt-api-test' }] }) };
  return { status: 200, body: JSON.stringify({ choices: [{ message: { content: '{"ok":true}' } }], usage: { prompt_tokens: 10, completion_tokens: 3 } }) };
};

before(async () => {
  identity.createUser({ username: 'admin', password: 'AdminPass123!', role: 'admin' });
  identity.createUser({ username: 'mfaadmin', password: 'MfaPass123!', role: 'admin' });
  identity.createUser({ username: 'viewer', password: 'ViewPass123!', role: 'readonly' });
  mfaSecret = identity.beginMfaEnrollment('mfaadmin', { password: 'MfaPass123!' }).secret;
  // Bestaetigung mit dem Code der Vorperiode; jeder TOTP-Code ist nur einmal gueltig
  // (Replay-Schutz), weitere Anmeldungen nutzen Wiederherstellungscodes.
  recovery = identity.confirmMfa('mfaadmin', totp.totp(mfaSecret, { time: Date.now() - 30000 })).recoveryCodes;
  agent = worker.start({ env: AGENT_ENV, intervalMs: 50, log: () => {}, deps: { request: mockRequest, sleep: async () => {} } });
  startServer(PORT, { AUTH_MODE: 'session' });
  startServer(PORT + 1, { AUTH_MODE: 'basic', DASHBOARD_USER: 'admin', DASHBOARD_PASSWORD_HASH: hashPassword('BasicPass123!') });
  startServer(PORT + 2, { AUTH_MODE: 'session', AI_MANAGEMENT_LOCKED: 'true' });
  await Promise.all([waitUp(BASE), waitUp(`http://127.0.0.1:${PORT + 1}`), waitUp(`http://127.0.0.1:${PORT + 2}`)]);
});

after(async () => {
  if (agent) agent.stop();
  for (const c of children) { try { c.kill('SIGTERM'); } catch { /* egal */ } }
  await Promise.all(children.map((c) => (c.exitCode !== null || c.signalCode ? null : new Promise((r) => c.once('exit', r)))));
  try { db.get()._raw.close(); } catch { /* egal */ }
  fs.rmSync(DATA, { recursive: true, force: true });
});

async function pollRequest(c, id) {
  for (let i = 0; i < 100; i++) {
    const r = await c.req('GET', `/api/v1/ai/requests/${id}`);
    if (r.json && r.json.state === 'done') return r.json.result;
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error('Auftrag nicht verarbeitet');
}

/* ------------------------------------------------------------------ Lesen und Rechte */

test('Status: ohne Anmeldung 401; readonly sieht den Status, darf aber nichts aendern; nie ein Key-Feld', async () => {
  assert.strictEqual((await fetch(BASE + '/api/v1/ai/status')).status, 401);
  const v = await client().login('viewer', 'ViewPass123!');
  const s = await v.req('GET', '/api/v1/ai/status');
  assert.strictEqual(s.status, 200);
  assert.deepStrictEqual([s.json.mode, s.json.copilot, s.json.management], ['rules-only', 'read-only', { allowed: false, reason: 'admin-required' }]);
  assert.ok(!/apiKey|"key":"[^"]/.test(s.text));
  assert.strictEqual((await v.req('PUT', '/api/v1/ai/settings', { enabled: true })).status, 403);
  assert.strictEqual((await v.req('POST', '/api/v1/ai/reauth', { password: 'ViewPass123!' })).status, 403);
});

test('Admin: ohne Re-Auth 401; ohne CSRF-Token oder mit fremdem Origin 403', async () => {
  const a = await client().login('admin', 'AdminPass123!');
  assert.deepStrictEqual([(await a.req('PUT', '/api/v1/ai/settings', { enabled: true })).status, (await a.req('PUT', '/api/v1/ai/settings', { enabled: true })).json.error], [401, 'reauth-required']);
  assert.strictEqual((await a.req('PUT', '/api/v1/ai/settings', { enabled: true }, { csrf: false })).status, 403);
  assert.strictEqual((await a.req('PUT', '/api/v1/ai/settings', { enabled: true }, { origin: 'https://evil.example' })).status, 403);
  assert.strictEqual((await a.req('POST', '/api/v1/ai/reauth', { password: 'AdminPass123!' }, { origin: 'https://evil.example' })).status, 403);
});

test('Re-Auth: falsches Passwort wird protokolliert (ohne Passwort), nach 5 Fehlversuchen Sperre', async () => {
  const a = await client().login('admin', 'AdminPass123!');
  for (let i = 0; i < 5; i++) assert.strictEqual((await a.req('POST', '/api/v1/ai/reauth', { password: `Falsch-${i}-Passwort` })).status, 401);
  const locked = await a.req('POST', '/api/v1/ai/reauth', { password: 'AdminPass123!' });
  assert.deepStrictEqual([locked.status, locked.json.error], [429, 'reauth-locked'], 'auch das richtige Passwort wird waehrend der Sperre abgelehnt');
  const rows = db.get().listAuthFailures({ limit: 50 }).filter((r) => r.user === 'admin');
  assert.ok(rows.length >= 5);
  assert.ok(!JSON.stringify(db.get()._raw.prepare('SELECT * FROM auth_failures').all()).includes('Falsch-'));
});

test('Re-Auth mit MFA: Passwort allein reicht nicht, falscher Code wird abgelehnt, richtiger Code erlaubt Aenderungen', async () => {
  const m = await client().login('mfaadmin', 'MfaPass123!', recovery[0]);
  assert.deepStrictEqual((await m.req('POST', '/api/v1/ai/reauth', { password: 'MfaPass123!' })).json, { error: 'mfa-required' });
  const wrong = totp.totp(mfaSecret) === '000000' ? '111111' : '000000';
  assert.deepStrictEqual((await m.req('POST', '/api/v1/ai/reauth', { password: 'MfaPass123!', mfa: wrong })).json, { error: 'mfa-invalid' });
  const current = totp.totp(mfaSecret);
  const ok = await m.req('POST', '/api/v1/ai/reauth', { password: 'MfaPass123!', mfa: current });
  assert.deepStrictEqual([ok.status, ok.json.ok, ok.json.mfaUsed], [200, true, true]);
  assert.deepStrictEqual((await m.req('POST', '/api/v1/ai/reauth', { password: 'MfaPass123!', mfa: current })).json, { error: 'mfa-replay' }, 'derselbe Code nicht erneut');
  assert.strictEqual((await m.req('PUT', '/api/v1/ai/settings', { privacyMode: 'strict' })).status, 200);
});

/* ------------------------------------------------------------------ Provider verwalten */

let admin;
test('Provider speichern mit write-only Key: Antwort nur "configured", Key nirgends lesbar', async () => {
  admin = await client().login('mfaadmin', 'MfaPass123!', recovery[1]);
  assert.strictEqual((await admin.req('POST', '/api/v1/ai/reauth', { password: 'MfaPass123!', mfa: recovery[2] })).status, 200);
  const r = await admin.req('PUT', '/api/v1/ai/providers/openai', { model: 'gpt-api-test', priceInputPerMTok: 1, priceOutputPerMTok: 2, apiKey: KEY });
  assert.strictEqual(r.status, 200, r.text);
  assert.strictEqual(r.json.key, 'configured');
  assert.deepStrictEqual([r.json.provider.key.configured, r.json.provider.modelStatus, r.json.provider.model], [true, 'untested', 'gpt-api-test']);
  assert.ok(!r.text.includes('DASHBOARDAPITESTKEY'));
  assert.strictEqual(secretStore.getKey('openai', { env: AGENT_ENV }), KEY, 'Agent hat den Key');
  const s = await admin.req('GET', '/api/v1/ai/status');
  assert.ok(!s.text.includes('DASHBOARDAPITESTKEY'));
  assert.strictEqual(s.json.mode, 'rules-only', 'ungetestet -> rules-only');
});

test('Base-URL: nur fuer OpenAI-kompatibel; interne/Metadata/LAN-Ziele und lokale Ziele ohne Freigabe werden abgelehnt', async () => {
  const bad = [
    ['openai', { baseUrl: 'https://93.184.215.14/v1' }, 'base-url-not-allowed'],
    ['openai-compatible', { model: 'm', baseUrl: 'https://10.0.0.1/v1' }, 'ip-blocked:private'],
    ['openai-compatible', { model: 'm', baseUrl: 'https://169.254.169.254/v1' }, 'ip-blocked:metadata'],
    ['openai-compatible', { model: 'm', baseUrl: 'https://[fe80::1]/v1' }, 'ip-blocked:link-local'],
    ['openai-compatible', { model: 'm', baseUrl: 'https://pve.local:8006/' }, 'port-not-allowed'],
    ['openai-compatible', { model: 'm', baseUrl: 'http://api.example.net/v1' }, 'scheme-not-allowed'],
    ['openai-compatible', { model: 'm', baseUrl: 'http://127.0.0.1:1234/v1' }, 'local-not-allowed'],
    ['openai-compatible', { model: 'm', baseUrl: 'http://localhost:1234/v1' }, 'scheme-not-allowed'],
  ];
  for (const [id, body, reason] of bad) {
    const r = await admin.req('PUT', `/api/v1/ai/providers/${id}`, body);
    assert.strictEqual(r.status, 400, `${body.baseUrl}`);
    assert.ok(r.json.error === reason || r.json.reason === reason, `${body.baseUrl}: ${r.text}`);
  }
  const ok = await admin.req('PUT', '/api/v1/ai/providers/openai-compatible', { model: 'meta-llama/Llama-3.1-8B-Instruct', baseUrl: 'https://93.184.215.14/v1' });
  assert.deepStrictEqual([ok.status, ok.json.provider.baseUrl, ok.json.provider.model], [200, 'https://93.184.215.14/v1', 'meta-llama/Llama-3.1-8B-Instruct']);
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/providers/ollama', { apiKey: KEY })).json.error, 'no-key-for-provider');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/providers/openai', { apiKey: 'zu kurz' })).json.error, 'invalid-key-format');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/providers/openai', { model: 'x', evil: 1 })).json.error, 'unknown-field');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/providers/nope', { model: 'x' })).status, 404);
});

test('Verbindungstest laeuft im Agenten mit denselben Regeln; erst danach "available" und mode "ai"', async () => {
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { activeProvider: 'openai', enabled: true })).status, 200);
  const t = await admin.req('POST', '/api/v1/ai/providers/openai/test');
  assert.strictEqual(t.status, 202);
  const res = await pollRequest(admin, t.json.requestId);
  assert.deepStrictEqual([res.ok, res.status, res.modelListed], [true, 'available', true]);
  const s = await admin.req('GET', '/api/v1/ai/status');
  assert.deepStrictEqual([s.json.mode, s.json.providers.openai.modelStatus], ['ai', 'available']);
  assert.ok(providerCalls.every((c) => c.kind === 'cloud' && c.url.startsWith('https://api.openai.com/v1/')));
  const ml = await admin.req('POST', '/api/v1/ai/providers/openai/models');
  assert.deepStrictEqual(await pollRequest(admin, ml.json.requestId), { action: 'list-models', provider: 'openai', ok: true, count: 1 });
  const ssrf = await admin.req('POST', '/api/v1/ai/providers/openai-compatible/test');
  assert.strictEqual((await pollRequest(admin, ssrf.json.requestId)).ok, false, 'Ziel ohne Key/erreichbaren Server -> ehrlich nicht verfuegbar');
});

test('Einstellungen: Grenzen werden geprueft, unbekannte Felder abgelehnt', async () => {
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { maxTokensPerRequest: 10 })).json.field, 'maxTokensPerRequest');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { monthlyCostLimit: -1 })).json.field, 'monthlyCostLimit');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { analysisIntervalMinutes: 5 })).json.field, 'analysisIntervalMinutes');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { privacyMode: 'off' })).status, 400);
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { apiKey: KEY })).json.error, 'unknown-field');
  const ok = await admin.req('PUT', '/api/v1/ai/settings', { analysisIntervalMinutes: 120, maxTokensPerRequest: 512, monthlyCostLimit: 2.5, privacyMode: 'strict' });
  assert.deepStrictEqual([ok.json.settings.analysisIntervalMinutes, ok.json.settings.maxTokensPerRequest, ok.json.settings.monthlyCostLimit, ok.json.settings.scheduledAnalysis], [120, 512, 2.5, false], 'Zeitplan standardmaessig aus');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { scheduledAnalysis: 'ja' })).json.field, 'scheduledAnalysis');
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { scheduledAnalysis: true })).json.settings.scheduledAnalysis, true);
  assert.strictEqual((await admin.req('PUT', '/api/v1/ai/settings', { scheduledAnalysis: false })).json.settings.scheduledAnalysis, false);
});

test('Provider entfernen: Konfiguration weg, Key beim Agenten entfernt, wieder rules-only', async () => {
  const r = await admin.req('DELETE', '/api/v1/ai/providers/openai');
  assert.deepStrictEqual([r.status, r.json.key], [200, 'removed']);
  assert.strictEqual(secretStore.getKey('openai', { env: AGENT_ENV }), null);
  assert.deepStrictEqual([r.json.status.mode, r.json.status.activeProvider, r.json.status.providers.openai.key.configured], ['rules-only', null, false]);
});

test('Basic-Modus und AI_MANAGEMENT_LOCKED: Status lesbar, Aenderungen verweigert (CLI bleibt Recovery-Weg)', async () => {
  const basic = `http://127.0.0.1:${PORT + 1}`;
  const auth = { Authorization: 'Basic ' + Buffer.from('admin:BasicPass123!').toString('base64'), 'Content-Type': 'application/json' };
  const s = await fetch(basic + '/api/v1/ai/status', { headers: auth });
  assert.deepStrictEqual([s.status, (await s.json()).management.reason], [200, 'ai-management-requires-session-mode']);
  const w = await fetch(basic + '/api/v1/ai/settings', { method: 'PUT', headers: auth, body: '{"enabled":true}' });
  assert.deepStrictEqual([w.status, (await w.json()).error], [403, 'ai-management-requires-session-mode']);
  const l = await client(`http://127.0.0.1:${PORT + 2}`).login('admin', 'AdminPass123!');
  assert.deepStrictEqual((await l.req('POST', '/api/v1/ai/reauth', { password: 'AdminPass123!' })).json, { error: 'ai-management-locked' });
});

test('Keine Keys in Antworten, Server-Logs, Dateien des Dashboards, Audit-Events; Audit nur Provider-ID und Aktion', async () => {
  const files = ['ai-config.json', 'ai-state.json'].map((f) => path.join(DATA, f)).filter((f) => fs.existsSync(f)).map((f) => fs.readFileSync(f, 'utf8'));
  const hd = path.join(DATA, 'ai-handoff');
  const handoffFiles = fs.readdirSync(hd).map((n) => fs.readFileSync(path.join(hd, n), 'utf8'));
  const events = db.get()._raw.prepare("SELECT type, evidence FROM events WHERE type LIKE 'ai-%'").all();
  const all = [...output, ...files, ...handoffFiles, JSON.stringify(events), JSON.stringify(db.get()._raw.prepare('SELECT * FROM ai_usage').all())].join('\n');
  assert.ok(!all.includes('DASHBOARDAPITESTKEY'), 'Key darf nirgends auftauchen');
  assert.ok(events.length >= 5);
  for (const e of events) {
    const ev = JSON.parse(e.evidence);
    assert.ok(ev.every((x) => /^(provider|action|reason)=[a-z0-9:._-]+$/.test(x)), `${e.type}: ${e.evidence}`);
  }
});

test('Re-Auth gilt 5 Minuten und nur fuer dieselbe Sitzung', async () => {
  const routes = {};
  const app = { get: (p, h) => { routes[`GET ${p}`] = h; }, post: (p, h) => { routes[`POST ${p}`] = h; }, put: (p, h) => { routes[`PUT ${p}`] = h; }, delete: (p, h) => { routes[`DELETE ${p}`] = h; } };
  let t = 1_000_000;
  require('../server/lib/ai/dashboardApi').mount(app, { authMode: 'session', env: { SERVNIX_DATA_DIR: DATA }, now: () => t,
    identity: { verifyPassword: (u, p) => ({ ok: p === 'pw', mfaRequired: false }), verifyMfa: () => false } });
  const call = async (key, req) => { let out; const res = { status(c) { out = { code: c }; return this; }, json(b) { out = { code: (out && out.code) || 200, body: b }; return this; } }; await routes[key]({ params: {}, body: {}, ...req }, res); return out; };
  const sess = (id) => ({ user: { username: 'admin', role: 'admin' }, _svSessionId: id });
  assert.strictEqual((await call('POST /api/v1/ai/reauth', { ...sess('A'), body: { password: 'pw' } })).code, 200);
  assert.strictEqual((await call('PUT /api/v1/ai/settings', { ...sess('A'), body: { privacyMode: 'strict' } })).code, 200);
  assert.strictEqual((await call('PUT /api/v1/ai/settings', { ...sess('B'), body: { privacyMode: 'strict' } })).body.error, 'reauth-required', 'andere Sitzung');
  t += 5 * 60 * 1000 + 1;
  assert.strictEqual((await call('PUT /api/v1/ai/settings', { ...sess('A'), body: { privacyMode: 'strict' } })).body.error, 'reauth-required', 'abgelaufen');
});

test('Copilot: lesen fuer alle Rollen, anfordern nur Admin; Ergebnis kommt aus dem Agenten, immer mit Freigabe-Pflicht', async () => {
  const now = new Date().toISOString();
  db.get().sentinelUpsertIncident({
    incidentId: 'api-inc-1', dedupKey: 'SN-SSH-001|203.0.113.50', scenarioId: 'SN-SSH-001', entityType: 'ip', entityKey: '203.0.113.50', affectedService: 'ssh',
    status: 'open', severity: 'high', confidence: 0.6, firstSeen: now, lastSeen: now, lastDetectedAt: now, detections: 1, lastCount: 10, peakCount: 10, threshold: 8, windowSec: 600,
    suppressed: 0, evidence: ['10 Fehlversuche von 203.0.113.50'], confidenceBreakdown: {}, recommendation: { type: 'observe', target: null }, details: {}, sources: [], createdAt: now, updatedAt: now, closedAt: null, reopenedFrom: null,
  });
  const v = await client().login('viewer', 'ViewPass123!');
  assert.deepStrictEqual((await v.req('GET', '/api/v1/ai/copilot/incidents/api-inc-1')).json, { analysis: null });
  assert.strictEqual((await v.req('POST', '/api/v1/ai/copilot/incidents/api-inc-1/analyze')).status, 403);
  assert.strictEqual((await v.req('GET', '/api/v1/ai/copilot/incidents/..%2Fetc')).status, 400);
  const r = await admin.req('POST', '/api/v1/ai/copilot/incidents/api-inc-1/analyze');
  assert.strictEqual(r.status, 202);
  const res = await pollRequest(admin, r.json.requestId);
  assert.strictEqual(res.action, 'copilot-analyze');
  const a = (await v.req('GET', '/api/v1/ai/copilot/incidents/api-inc-1')).json.analysis;
  assert.ok(a, 'Analyse gespeichert');
  assert.deepStrictEqual([a.result.requiresApproval, a.result.auto, a.result.executable], [true, false, false]);
  assert.strictEqual(a.result.source, 'rules-only', 'KI nicht aktiv (Provider entfernt) -> ehrlicher Fallback ohne Anfrage');
  assert.strictEqual(a.result.summary, 'Insufficient evidence — manual investigation required.');
  assert.ok(Array.isArray((await v.req('GET', '/api/v1/ai/copilot/analyses?limit=5')).json.analyses));
  const basic = `http://127.0.0.1:${PORT + 1}`;
  const auth = { Authorization: 'Basic ' + Buffer.from('admin:BasicPass123!').toString('base64') };
  assert.strictEqual((await fetch(basic + '/api/v1/ai/copilot/incidents/api-inc-1/analyze', { method: 'POST', headers: auth })).status, 403);
});
