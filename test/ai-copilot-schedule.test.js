'use strict';

/**
 * Geplante Copilot-Analysen: Standard aus, nur mit AI_ENABLED=true (Umgebung) +
 * enabled + Zeitplan + getestetem Modell; nur neue relevante Incidents
 * (Deduplizierung per Revision), hoechstens N pro Lauf, Limits stoppen den Lauf,
 * kein Provider -> rules-only ohne Anfrage, Fehler stoppen nichts, Intervall.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert');

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-cp-sched-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;
for (const k of Object.keys(process.env)) if (k.startsWith('AI_')) delete process.env[k];
const BASE_ENV = { SERVNIX_DATA_DIR: DATA, SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, 'agent-secrets'), NODE_TLS_REJECT_UNAUTHORIZED: '' };
const ON = { ...BASE_ENV, AI_ENABLED: 'true' };

const db = require('../server/lib/db');
const cfgStore = require('../server/lib/ai/configStore');
const secretStore = require('../server/lib/ai/secretStore');
const stateStore = require('../server/lib/ai/stateStore');
const gateway = require('../server/lib/ai/gateway');
const sched = require('../server/lib/ai/copilotSchedule');

const NOW = Date.now();
after(() => { try { db.get()._raw.close(); } catch { /* egal */ } fs.rmSync(DATA, { recursive: true, force: true }); });

const answer = { summary: 'Brute-Force', severity: 'high', confidence: 0.8, evidence: [{ ref: 'E1', note: 'n' }], affectedService: 'ssh', possibleImpact: 'x', recommendedNextStep: { type: 'review', description: 'pruefen' }, canTakeWebsiteOffline: false, requiresApproval: true, rollbackAvailable: false, expiration: new Date(NOW + 3600e3).toISOString(), dataSources: [], uncertainty: 'u', basis: 'measured' };
function mock(content = answer, { status = 200 } = {}) {
  const calls = [];
  const fn = async (o) => {
    calls.push(o);
    if (o.url.endsWith('/models')) return { status: 200, body: JSON.stringify({ data: [{ id: 'gpt-sched' }] }) };
    const probe = /connectivity check/.test(JSON.parse(o.body).messages[0].content);
    if (!probe && status !== 200) return { status, body: '{}' };
    return { status: 200, body: JSON.stringify({ choices: [{ message: { content: probe ? '{"ok":true}' : JSON.stringify(content) } }], usage: { prompt_tokens: 100, completion_tokens: 30 } }) };
  };
  fn.calls = calls;
  fn.analyses = () => calls.filter((c) => c.url.endsWith('/chat/completions') && !/connectivity check/.test(JSON.parse(c.body).messages[0].content));
  return fn;
}

let seq = 0;
function addIncident(over = {}) {
  const t = new Date(NOW - 60e3).toISOString();
  const inc = {
    incidentId: `sched-${++seq}`, dedupKey: `SN-SSH-001|203.0.113.${seq}`, scenarioId: 'SN-SSH-001', entityType: 'ip', entityKey: `203.0.113.${seq}`, affectedService: 'ssh',
    status: 'open', severity: 'high', confidence: 0.7, firstSeen: t, lastSeen: t, lastDetectedAt: t, detections: 1, lastCount: 10, peakCount: 10, threshold: 8, windowSec: 600, suppressed: 0,
    evidence: [`10 Fehlversuche von 203.0.113.${seq}`], confidenceBreakdown: {}, recommendation: { type: 'observe', target: null }, details: {}, sources: [{ id: 'journald', status: 'available' }],
    createdAt: t, updatedAt: t, closedAt: null, reopenedFrom: null, ...over,
  };
  db.get().sentinelUpsertIncident(inc);
  return inc;
}

async function setupAi({ scheduled = true, enabled = true } = {}) {
  cfgStore.upsertProvider('openai', { model: 'gpt-sched', priceInputPerMTok: 1, priceOutputPerMTok: 2 }, { env: ON });
  cfgStore.applySettings({ activeProvider: 'openai', enabled, scheduledAnalysis: scheduled }, { env: ON });
  secretStore.setKey('openai', ['sk-proj', 'SCHEDTESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-'), { env: ON });
  assert.strictEqual((await gateway.testConnection('openai', { env: ON, deps: { request: mock() } })).status, 'available');
}

beforeEach(() => {
  for (const f of ['ai-config.json', 'ai-state.json']) fs.rmSync(path.join(DATA, f), { force: true });
  fs.rmSync(path.join(DATA, 'agent-secrets'), { recursive: true, force: true });
  db.get()._raw.exec('DELETE FROM ai_usage; DELETE FROM copilot_analyses; DELETE FROM sentinel_incidents;');
});

test('Standard: Zeitplan aus – ohne AI_ENABLED=true in der Umgebung keine Anfrage, auch wenn alles andere an ist', async () => {
  await setupAi();
  addIncident();
  const request = mock();
  const r = await sched.runOnce({ env: BASE_ENV, deps: { request }, now: NOW });
  assert.deepStrictEqual([r.outcome, r.reason], ['skipped', 'env-not-enabled']);
  assert.strictEqual(request.calls.length, 0);
  assert.strictEqual(cfgStore.load({ env: BASE_ENV }).scheduledAnalysis, true);
  fs.rmSync(path.join(DATA, 'ai-config.json'));
  assert.strictEqual(cfgStore.load({ env: ON }).scheduledAnalysis, false, 'ohne Konfiguration: aus');
});

test('Schalter "Geplante Analysen" aus oder KI deaktiviert -> keine Anfrage', async () => {
  await setupAi({ scheduled: false });
  addIncident();
  const request = mock();
  assert.strictEqual((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, 'schedule-disabled');
  cfgStore.applySettings({ scheduledAnalysis: true, enabled: false }, { env: ON });
  assert.strictEqual((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, 'disabled');
  assert.strictEqual((await sched.runOnce({ env: { ...ON, AI_FORCE_DISABLED: 'true' }, deps: { request }, now: NOW })).reason, 'force-disabled');
  assert.strictEqual(request.calls.length, 0);
});

test('Kein Provider oder ungetestetes Modell -> rules-only ohne Anfrage und ohne gespeicherte Analyse', async () => {
  cfgStore.applySettings({ enabled: true, scheduledAnalysis: true }, { env: ON });
  addIncident();
  const request = mock();
  assert.match((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, /^rules-only:no-provider/);
  cfgStore.upsertProvider('openai', { model: 'gpt-sched', priceInputPerMTok: 1, priceOutputPerMTok: 2 }, { env: ON });
  cfgStore.applySettings({ activeProvider: 'openai' }, { env: ON });
  secretStore.setKey('openai', ['sk-proj', 'SCHEDTESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-'), { env: ON });
  assert.match((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, /^rules-only:key-missing/, 'Key-Status noch nicht vom Agenten veroeffentlicht');
  require('../server/lib/ai/agentWorker').publish(ON); // wie nach einer Uebergabe bzw. per CLI
  assert.match((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, /^rules-only:untested/);
  assert.strictEqual(request.calls.length, 0);
  assert.strictEqual(db.get().listCopilotAnalyses({}).length, 0);
});

test('Nur neue relevante Incidents; Deduplizierung; neue Revision wird erneut analysiert', async () => {
  await setupAi();
  const a = addIncident({ severity: 'high' });
  addIncident({ severity: 'medium' });
  addIncident({ severity: 'low' });
  addIncident({ status: 'resolved' });
  addIncident({ evidence: [] });
  const request = mock();
  const r1 = await sched.runOnce({ env: ON, deps: { request }, now: NOW });
  assert.deepStrictEqual([r1.outcome, r1.analyzed, r1.candidates], ['done', 2, 2], 'nur high + medium, offen, mit Belegen');
  assert.strictEqual(request.analyses().length, 2, 'genau eine Anfrage je Incident');
  assert.ok(request.analyses().every((c) => /servnix-incident-summary/.test(c.body) && /"totalIncidents\\":1/.test(c.body)), 'zusammengefasst, je ein Incident');
  assert.ok(db.get().listCopilotAnalyses({}).every((x) => x.result.trigger === 'schedule' && x.result.requiresApproval === true));
  const r2 = await sched.runOnce({ env: ON, deps: { request }, now: NOW + 3600e3 });
  assert.deepStrictEqual([r2.outcome, r2.reason, r2.analyzed, r2.skippedDuplicates], ['idle', 'no-new-incident', 0, 2]);
  assert.strictEqual(request.analyses().length, 2, 'keine Analyse ohne neuen relevanten Incident');
  db.get().sentinelUpsertIncident({ ...a, lastCount: 55, detections: 2, updatedAt: new Date(NOW + 60e3).toISOString() });
  const r3 = await sched.runOnce({ env: ON, deps: { request }, now: NOW + 7200e3 });
  assert.deepStrictEqual([r3.analyzed, r3.skippedDuplicates], [1, 1]);
});

test('Ohne relevante Incidents: keine Anfrage', async () => {
  await setupAi();
  addIncident({ severity: 'low' });
  const request = mock();
  const r = await sched.runOnce({ env: ON, deps: { request }, now: NOW });
  assert.deepStrictEqual([r.outcome, r.reason], ['idle', 'no-relevant-incident']);
  assert.strictEqual(request.calls.length, 0);
  assert.strictEqual((await sched.runOnce({ env: { ...ON, AI_COPILOT_MIN_SEVERITY: 'low' }, deps: { request }, now: NOW })).analyzed, 1, 'Schwelle konfigurierbar');
});

test('Hoechstens AI_COPILOT_MAX_PER_RUN je Lauf; Intervall wird eingehalten', async () => {
  await setupAi();
  for (let i = 0; i < 6; i++) addIncident();
  const request = mock();
  assert.strictEqual((await sched.runOnce({ env: { ...ON, AI_COPILOT_MAX_PER_RUN: '2' }, deps: { request }, now: NOW })).analyzed, 2);
  assert.strictEqual((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).analyzed, 3, 'Standard 3');
  const notDue = await sched.runOnce({ env: ON, deps: { request }, now: NOW + 60e3, lastRunAt: new Date(NOW).toISOString() });
  assert.deepStrictEqual([notDue.outcome, notDue.reason], ['skipped', 'not-due']);
  const due = await sched.runOnce({ env: ON, deps: { request }, now: NOW + 61 * 60e3, lastRunAt: new Date(NOW).toISOString() });
  assert.strictEqual(due.analyzed, 1, 'nach Ablauf des Intervalls (Standard 60 min) der Rest');
});

test('Limits stoppen den Lauf sofort (Rate-, Kostenlimit)', async () => {
  await setupAi();
  for (let i = 0; i < 5; i++) addIncident();
  cfgStore.applySettings({ maxRequestsPerHour: 4 }, { env: ON }); // Test hat bereits 2 Anfragen verbraucht
  const request = mock();
  const r = await sched.runOnce({ env: ON, deps: { request }, now: NOW });
  assert.deepStrictEqual([r.outcome, r.reason], ['stopped', 'rate-limit']);
  assert.ok(request.analyses().length <= 2);
  cfgStore.applySettings({ maxRequestsPerHour: 500, monthlyCostLimit: 0 }, { env: ON });
  const n = request.analyses().length;
  assert.deepStrictEqual((await sched.runOnce({ env: ON, deps: { request }, now: NOW })).reason, 'cost-limit');
  assert.strictEqual(request.analyses().length, n);
});

test('Provider-Fehler oder kaputter Speicher: kein Throw; Dauerbetrieb laeuft weiter', async () => {
  await setupAi();
  addIncident();
  const r = await sched.runOnce({ env: ON, deps: { request: mock(answer, { status: 503 }), sleep: async () => {} }, now: NOW });
  assert.ok(['stopped', 'done'].includes(r.outcome));
  const broken = { sentinelListIncidents() { throw Object.assign(new Error('db'), { code: 'SQLITE_BUSY' }); } };
  assert.deepStrictEqual((await sched.runOnce({ env: ON, now: NOW, store: broken })).outcome, 'error');
  const timers = { setInterval: (fn) => { timers.fn = fn; return { unref() {} }; }, clearInterval() {} };
  const logs = [];
  const job = sched.start({ env: ON, deps: { request: mock() }, timers, log: (l) => logs.push(l) });
  await job.tick();
  const st = stateStore.read({ env: ON }).schedule;
  assert.ok(st && st.lastRunAt && ['done', 'idle'].includes(st.outcome), JSON.stringify(st));
  assert.ok(!JSON.stringify([logs, st]).includes('SCHEDTESTKEY'));
  job.stop();
});

test('Zeitplan-Modul bindet keine Aktion, Firewall oder Shell ein', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'server', 'lib', 'ai', 'copilotSchedule.js'), 'utf8');
  assert.doesNotMatch(src, /require\(['"](child_process|\.\.\/(firewall|blocklist|actions|privilegedHelper|fwCommandQueue|shield|exec))['"]\)/);
});
