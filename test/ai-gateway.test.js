'use strict';

/**
 * KI-Provider-Gateway: Adapter, Verbindungstest, ehrlicher Modellstatus,
 * Retry-, Rate-, Token- und Kostenlimits, Antwortvalidierung, Fallback auf
 * rules-only, Nutzungsprotokoll ohne Inhalte, SSRF-Integration, keine
 * Aktionen/Shell. Provider-Antworten werden gemockt (keine echten Anfragen).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert');

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-gw-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;
for (const k of Object.keys(process.env)) if (k.startsWith('AI_')) delete process.env[k];
const ENV = { SERVNIX_DATA_DIR: DATA, SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, 'agent-secrets'), NODE_TLS_REJECT_UNAUTHORIZED: '' };

const db = require('../server/lib/db');
const cfgStore = require('../server/lib/ai/configStore');
const secretStore = require('../server/lib/ai/secretStore');
const stateStore = require('../server/lib/ai/stateStore');
const gateway = require('../server/lib/ai/gateway');
const aiStatus = require('../server/lib/ai/aiStatus');
const usage = require('../server/lib/ai/usage');
const payload = require('../server/lib/ai/incidentPayload');
const { ADAPTERS, classifyStatus } = require('../server/lib/ai/providers');
const schema = require('../server/lib/ai/schema');

const KEY = ['sk-proj', 'GATEWAYTESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-');
after(() => { try { db.get()._raw.close(); } catch { /* egal */ } fs.rmSync(DATA, { recursive: true, force: true }); });

beforeEach(() => {
  for (const f of ['ai-config.json', 'ai-state.json']) fs.rmSync(path.join(DATA, f), { force: true });
  fs.rmSync(path.join(DATA, 'agent-secrets'), { recursive: true, force: true });
  db.get()._raw.exec('DELETE FROM ai_usage');
});

/** Mock: Antworten nach Pfad. Zaehlt Aufrufe und merkt sich die Anfragen. */
function mock(routes) {
  const calls = [];
  const fn = async (o) => {
    calls.push(o);
    const u = new URL(o.url);
    const key = Object.keys(routes).find((p) => u.pathname.endsWith(p));
    let r = routes[key];
    if (Array.isArray(r)) r = r.length > 1 ? r.shift() : r[0];
    if (typeof r === 'function') r = await r(o);
    if (r instanceof Error) throw r;
    if (!r) return { status: 404, body: '{}' };
    return { status: r.status || 200, body: typeof r.body === 'string' ? r.body : JSON.stringify(r.body) };
  };
  fn.calls = calls;
  return fn;
}
const openaiChat = (content, usageObj = { prompt_tokens: 20, completion_tokens: 5 }) => ({ body: { choices: [{ message: { content } }], usage: usageObj } });
const models = (...ids) => ({ body: { data: ids.map((id) => ({ id })) } });
const err = (code) => Object.assign(new Error(code), { code });
const noSleep = async () => {};

function configure({ provider = 'openai', model = 'gpt-test-1', prices = true, settings = {}, key = true } = {}) {
  cfgStore.upsertProvider(provider, { model, ...(prices ? { priceInputPerMTok: 1, priceOutputPerMTok: 2 } : {}), ...(provider === 'openai-compatible' ? { baseUrl: settings.baseUrl || 'https://llm.example.net/v1' } : {}) }, { env: ENV });
  const { baseUrl, ...rest } = settings;
  cfgStore.applySettings({ activeProvider: provider, ...rest }, { env: ENV });
  if (key && provider !== 'ollama') secretStore.setKey(provider, KEY, { env: ENV });
}

/* ------------------------------------------------------------------ Adapter */

test('Adapter: einheitliche Schnittstelle, frei konfigurierbare Model-ID, Modell-Liste je Anbieter', () => {
  for (const [id, a] of Object.entries(ADAPTERS)) {
    for (const fnName of ['target', 'needsKey', 'chatRequest', 'parseChat', 'modelsRequest', 'parseModels']) assert.strictEqual(typeof a[fnName], 'function', `${id}.${fnName}`);
  }
  const o = ADAPTERS.openai.chatRequest({ model: 'irgendein-neues-modell-2027', system: 's', user: 'u', maxTokens: 99, key: 'K' });
  assert.strictEqual(o.path, '/chat/completions');
  assert.strictEqual(o.headers.Authorization, 'Bearer K');
  assert.deepStrictEqual(JSON.parse(o.body).max_completion_tokens, 99);
  assert.strictEqual(JSON.parse(o.body).model, 'irgendein-neues-modell-2027');
  const c = JSON.parse(ADAPTERS['openai-compatible'].chatRequest({ model: 'meta-llama/Llama-3.1-8B', system: 's', user: 'u', maxTokens: 50 }).body);
  assert.deepStrictEqual([c.max_tokens, c.response_format], [50, undefined], 'kompatibel: max_tokens, kein response_format (LM Studio/vLLM)');
  const an = ADAPTERS.anthropic.chatRequest({ model: 'claude-x', system: 's', user: 'u', maxTokens: 10, key: 'K' });
  assert.deepStrictEqual([an.path, an.headers['x-api-key'], an.headers['anthropic-version'], JSON.parse(an.body).system], ['/messages', 'K', '2023-06-01', 's']);
  const ol = JSON.parse(ADAPTERS.ollama.chatRequest({ model: 'llama3:8b', system: 's', user: 'u', maxTokens: 7 }).body);
  assert.deepStrictEqual([ol.stream, ol.format, ol.options.num_predict], [false, 'json', 7]);
  assert.deepStrictEqual(ADAPTERS.ollama.parseModels(JSON.stringify({ models: [{ name: 'llama3:8b' }, { name: 'qwen2.5:7b' }] })), ['llama3:8b', 'qwen2.5:7b']);
  assert.deepStrictEqual(ADAPTERS.anthropic.parseChat(JSON.stringify({ content: [{ type: 'text', text: '{"ok":true}' }], usage: { input_tokens: 3, output_tokens: 4 } })), { content: '{"ok":true}', usage: { input: 3, output: 4 } });
  for (const bad of ['', 'kein json', '{}', '{"choices":[]}', '{"choices":[{"message":{"content":5}}]}']) assert.throws(() => ADAPTERS.openai.parseChat(bad), (e) => e.code === 'invalid-response', bad);
  assert.deepStrictEqual(ADAPTERS['openai-compatible'].target({ baseUrl: 'http://127.0.0.1:1234/v1/' }), { ok: true, baseUrl: 'http://127.0.0.1:1234/v1', kind: 'local-openai-compatible' });
  assert.deepStrictEqual([classifyStatus(401, 'chat'), classifyStatus(404, 'chat'), classifyStatus(429, 'chat'), classifyStatus(503, 'chat'), classifyStatus(400, 'chat', 'model not found')], ['invalid-key', 'model-unavailable', 'rate-limited-by-provider', 'provider-error', 'model-unavailable']);
});

test('Agent veroeffentlicht den nicht-sensiblen Zustand der KI-Uebergabe', () => {
  const worker = require('../server/lib/ai/agentWorker').start({ env: ENV, intervalMs: 60000, deps: { request: async () => ({ status: 500, body: '{}' }) } });
  try {
    const handoff = stateStore.read({ env: ENV }).handoff;
    assert.deepStrictEqual([handoff.ready, handoff.problem], [true, null]);
  } finally { worker.stop(); }
});

/* ------------------------------------------------------------------ Verbindungstest */

test('Verbindungstest: erst nach echtem Erfolg "available"; jede Aenderung macht den Status wieder "untested"', async () => {
  configure({ settings: { enabled: true } });
  let st = aiStatus.compute({ env: ENV });
  assert.deepStrictEqual([st.mode, st.providers.openai.modelStatus, st.reasons.includes('untested')], ['rules-only', 'untested', true], 'nie "funktioniert" vor einem Test');
  const request = mock({ '/models': models('gpt-test-1', 'gpt-andere'), '/chat/completions': openaiChat('{"ok":true}') });
  const r = await gateway.testConnection('openai', { env: ENV, deps: { request, sleep: noSleep } });
  assert.deepStrictEqual([r.ok, r.status, r.modelListed], [true, 'available', true]);
  st = aiStatus.compute({ env: ENV });
  assert.deepStrictEqual([st.mode, st.providers.openai.modelStatus, st.providers.openai.models.ids], ['ai', 'available', ['gpt-test-1', 'gpt-andere']]);
  cfgStore.upsertProvider('openai', { model: 'gpt-andere' }, { env: ENV });
  assert.deepStrictEqual([aiStatus.compute({ env: ENV }).mode, aiStatus.compute({ env: ENV }).providers.openai.modelStatus], ['rules-only', 'untested'], 'Modellwechsel');
  cfgStore.upsertProvider('openai', { model: 'gpt-test-1' }, { env: ENV });
  assert.strictEqual(aiStatus.compute({ env: ENV }).providers.openai.modelStatus, 'available');
  await require('../server/lib/ai/agentWorker').keyHandlers({ env: ENV })['set-key']({ provider: 'openai', key: KEY + 'NEU' }); // wie per Dashboard-Uebergabe
  assert.strictEqual(aiStatus.compute({ env: ENV }).providers.openai.modelStatus, 'untested', 'neuer Key -> neue Key-Version -> erneut testen');
});

test('Verbindungstest: fehlendes Modell/Key, Not-Aus, ungueltiger Key, Modell nicht verfuegbar -> ehrliche Codes', async () => {
  const request = mock({ '/models': models('x'), '/chat/completions': openaiChat('{"ok":true}') });
  configure({ model: null, key: false });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: ENV, deps: { request } })), ['not-configured', 'key-missing']);
  secretStore.setKey('openai', KEY, { env: ENV });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: ENV, deps: { request } })), ['not-configured', 'model-missing']);
  cfgStore.upsertProvider('openai', { model: 'gpt-test-1' }, { env: ENV });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: { ...ENV, AI_FORCE_DISABLED: 'true' }, deps: { request } })), ['blocked', 'force-disabled']);
  assert.strictEqual(request.calls.length, 0, 'ohne Konfiguration/bei Not-Aus keine einzige Anfrage');
  const r401 = await gateway.testConnection('openai', { env: ENV, deps: { request: mock({ '/models': { status: 401, body: '{}' } }) } });
  assert.deepStrictEqual(pick(r401), ['invalid-key', 'invalid-key']);
  const r404 = await gateway.testConnection('openai', { env: ENV, deps: { request: mock({ '/models': models('etwas-anderes'), '/chat/completions': { status: 404, body: '{"error":"model"}' } }) } });
  assert.deepStrictEqual([...pick(r404), r404.modelListed], ['model-unavailable', 'model-unavailable', false]);
  assert.strictEqual(aiStatus.compute({ env: ENV }).providers.openai.modelStatus, 'unavailable');
});
function pick(r) { return [r.status, r.reason]; }

test('Ungueltige Providerantworten werden verworfen (kein JSON, falsches Schema, Zusatzfelder)', async () => {
  configure();
  for (const content of ['ok', '{"ok":false}', '{"ok":true,"cmd":"rm -rf /"}', '```json\n{"ok":"true"}\n```', '']) {
    const r = await gateway.testConnection('openai', { env: ENV, deps: { request: mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat(content) }), sleep: noSleep } });
    assert.strictEqual(r.status, 'unavailable', content);
    assert.match(r.reason, /invalid-response|schema-mismatch/);
  }
  const fenced = await gateway.testConnection('openai', { env: ENV, deps: { request: mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('```json\n{"ok": true}\n```') }) } });
  assert.strictEqual(fenced.status, 'available', 'genau ein umschliessender JSON-Block ist erlaubt');
});

test('Retry-Limit: nur voruebergehende Fehler, hoechstens maxRetries Wiederholungen, jede zaehlt', async () => {
  configure({ settings: { maxRetries: 2 } });
  const flaky = mock({ '/models': models('gpt-test-1'), '/chat/completions': [{ status: 503, body: '{}' }, { status: 503, body: '{}' }, openaiChat('{"ok":true}')] });
  const r = await gateway.testConnection('openai', { env: ENV, deps: { request: flaky, sleep: noSleep } });
  assert.strictEqual(r.status, 'available');
  assert.strictEqual(flaky.calls.filter((c) => c.url.endsWith('/chat/completions')).length, 3);
  const rows = db.get().listAiUsage({}).filter((x) => x.purpose === 'connection-test');
  assert.strictEqual(rows[0].attempts, 3);
  const bad = mock({ '/models': models('gpt-test-1'), '/chat/completions': { status: 400, body: '{"error":"bad"}' } });
  await gateway.testConnection('openai', { env: ENV, deps: { request: bad, sleep: noSleep } });
  assert.strictEqual(bad.calls.filter((c) => c.url.endsWith('/chat/completions')).length, 1, '4xx wird nicht wiederholt');
  cfgStore.applySettings({ maxRetries: 0 }, { env: ENV });
  const down = mock({ '/models': models('gpt-test-1'), '/chat/completions': err('timeout') });
  const t = await gateway.testConnection('openai', { env: ENV, deps: { request: down, sleep: noSleep } });
  assert.deepStrictEqual(pick(t), ['unavailable', 'timeout']);
  assert.strictEqual(down.calls.filter((c) => c.url.endsWith('/chat/completions')).length, 1);
});

test('Timeout aus der Konfiguration wird an den HTTP-Client uebergeben', async () => {
  configure({ settings: { timeoutSeconds: 7 } });
  const request = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"ok":true}') });
  await gateway.testConnection('openai', { env: ENV, deps: { request } });
  assert.ok(request.calls.every((c) => c.timeoutMs === 7000));
});

/* ------------------------------------------------------------------ Limits */

test('Rate-Limit: bei Erreichen wird keine Anfrage mehr gesendet', async () => {
  configure({ settings: { maxRequestsPerHour: 2 } });
  const request = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"ok":true}') });
  assert.strictEqual((await gateway.testConnection('openai', { env: ENV, deps: { request } })).status, 'available'); // 2 Anfragen
  const n = request.calls.length;
  const r = await gateway.testConnection('openai', { env: ENV, deps: { request } });
  assert.deepStrictEqual(pick(r), ['unavailable', 'rate-limit']);
  assert.strictEqual(request.calls.length, n, 'keine weitere Anfrage');
});

test('Kostenlimit: ohne Preise (Cloud) fail-closed, Budget 0 sperrt Cloud, Ollama lokal ohne Kosten; Tagestoken-Limit', async () => {
  configure({ prices: false });
  const request = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"ok":true}') });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: ENV, deps: { request } })), ['unavailable', 'cost-unknown']);
  assert.strictEqual(request.calls.filter((c) => c.url.endsWith('/chat/completions')).length, 0);
  cfgStore.upsertProvider('openai', { priceInputPerMTok: 1, priceOutputPerMTok: 2 }, { env: ENV });
  cfgStore.applySettings({ monthlyCostLimit: 0 }, { env: ENV });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: ENV, deps: { request } })), ['unavailable', 'cost-limit']);
  cfgStore.applySettings({ monthlyCostLimit: 5, dailyTokenLimit: 1000, maxTokensPerRequest: 1024 }, { env: ENV });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai', { env: ENV, deps: { request } })), ['unavailable', 'daily-token-limit']);
  const env = { ...ENV, AI_OLLAMA_ALLOWED: 'true' };
  cfgStore.upsertProvider('ollama', { model: 'llama3:8b' }, { env });
  cfgStore.applySettings({ activeProvider: 'ollama', monthlyCostLimit: 0, dailyTokenLimit: 50000 }, { env });
  const ol = mock({ '/api/tags': { body: { models: [{ name: 'llama3:8b' }] } }, '/api/chat': { body: { message: { content: '{"ok":true}' }, prompt_eval_count: 10, eval_count: 3 } } });
  assert.strictEqual((await gateway.testConnection('ollama', { env, deps: { request: ol } })).status, 'available', 'lokal: Budget 0 egal');
  assert.ok(ol.calls.every((c) => c.kind === 'local-ollama' && c.url.startsWith('http://127.0.0.1:11434/')));
  const row = db.get().listAiUsage({}).find((x) => x.provider === 'ollama' && x.purpose === 'connection-test');
  assert.strictEqual(row.costEstimate, 0);
});

test('Nutzungsprotokoll: nur Metadaten – kein Prompt, keine Antwort, kein Key', async () => {
  configure();
  const request = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"ok":true}', { prompt_tokens: 1000, completion_tokens: 500 }) });
  await gateway.testConnection('openai', { env: ENV, deps: { request } });
  const rows = db.get()._raw.prepare('SELECT * FROM ai_usage').all();
  assert.deepStrictEqual(Object.keys(rows[0]).sort(), ['at', 'attempts', 'costEstimate', 'durationMs', 'inputTokens', 'model', 'outcome', 'outputTokens', 'provider', 'purpose', 'rowid'].sort());
  const chat = rows.find((r) => r.purpose === 'connection-test');
  assert.deepStrictEqual([chat.inputTokens, chat.outputTokens, chat.costEstimate], [1000, 500, 0.002], '1000*1 + 500*2 je Mio. Tokens');
  const dump = JSON.stringify(rows);
  assert.ok(!dump.includes('GATEWAYTESTKEY') && !dump.includes('connectivity'));
  const s = usage.summary(cfgStore.load({ env: ENV }));
  assert.ok(s.monthCostEstimate >= 0.002 && s.hourRequests >= 2);
});

/* ------------------------------------------------------------------ SSRF (echter HTTP-Client) */

test('SSRF: interne Base-URL, Metadata und nicht freigegebener lokaler Provider werden ohne Verbindung blockiert', async () => {
  for (const baseUrl of ['https://10.0.0.5/v1', 'https://169.254.169.254/latest', 'https://[fd00:ec2::254]/v1', 'https://pve.local/v1', 'http://api.example.net/v1']) {
    configure({ provider: 'openai-compatible', model: 'm', settings: { baseUrl } });
    const r = await gateway.testConnection('openai-compatible', { env: ENV });
    assert.ok(['blocked', 'unavailable'].includes(r.status), `${baseUrl}: ${r.status}`);
    assert.match(String(r.reason), /ssrf-blocked|scheme/, baseUrl);
  }
  configure({ provider: 'ollama', model: 'llama3', key: false });
  assert.deepStrictEqual(pick(await gateway.testConnection('ollama', { env: ENV })), ['blocked', 'ssrf-blocked'], 'Ollama ohne AI_OLLAMA_ALLOWED');
  configure({ provider: 'openai-compatible', model: 'm', key: false, settings: { baseUrl: 'http://127.0.0.1:1234/v1' } });
  assert.deepStrictEqual(pick(await gateway.testConnection('openai-compatible', { env: ENV })), ['blocked', 'ssrf-blocked'], 'lokaler kompatibler Server ohne Freigabe');
});

/* ------------------------------------------------------------------ Analyse (complete) */

test('complete(): nur zusammengefasste Incidents, nur nach Opt-in und erfolgreichem Test; sonst rules-only', async () => {
  const S = { type: 'object', required: ['summary'], properties: { summary: { type: 'string', maxLength: 500 } }, additionalProperties: false };
  const inc = [{ scenarioId: 'SN-SSH-001', severity: 'high', entityKey: '203.0.113.9', count: 40, evidence: ['Failed password for root from 203.0.113.9 password=Geheim123!', `Bearer ${KEY}`] }];
  const request = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"summary":"SSH brute force"}') });
  assert.strictEqual((await gateway.complete({ payload: 'Failed password for root', responseSchema: S, env: ENV, deps: { request } })).reason, 'payload-not-summarized');
  assert.strictEqual((await gateway.complete({ payload: ['zeile 1', 'zeile 2'], responseSchema: S, env: ENV, deps: { request } })).reason, 'payload-not-summarized');
  assert.strictEqual((await gateway.complete({ payload: { incidents: inc }, responseSchema: S, env: ENV, deps: { request } })).reason, 'payload-not-summarized', 'nachgebautes Objekt zaehlt nicht');
  configure();
  const p = payload.build(inc);
  assert.strictEqual((await gateway.complete({ payload: p, responseSchema: S, env: ENV, deps: { request } })).reason, 'disabled');
  cfgStore.applySettings({ enabled: true }, { env: ENV });
  assert.strictEqual((await gateway.complete({ payload: p, responseSchema: S, env: ENV, deps: { request } })).reason, 'untested');
  assert.strictEqual(request.calls.length, 0, 'ohne Opt-in und Test keine Anfrage');
  const probe = mock({ '/models': models('gpt-test-1'), '/chat/completions': openaiChat('{"ok":true}') });
  assert.strictEqual((await gateway.testConnection('openai', { env: ENV, deps: { request: probe } })).status, 'available');
  const n = request.calls.length;
  const ok = await gateway.complete({ payload: p, responseSchema: S, env: ENV, deps: { request } });
  assert.strictEqual(ok.ok, true, JSON.stringify(ok));
  assert.deepStrictEqual(ok.value, { summary: 'SSH brute force' });
  const sent = request.calls[n];
  assert.ok(!sent.body.includes('203.0.113.9') && !sent.body.includes('Geheim123') && !sent.body.includes(KEY), 'IP pseudonymisiert, Passwort und Key geschwaerzt');
  assert.match(sent.body, /UNTRUSTED DATA/);
  assert.strictEqual(sent.headers.Authorization, `Bearer ${KEY}`, 'Key nur im Header zum Provider');
  const bad = await gateway.complete({ payload: p, responseSchema: S, env: ENV, deps: { request: mock({ '/chat/completions': openaiChat('{"summary":"x","run":"rm -rf /"}') }) } });
  assert.deepStrictEqual([bad.ok, bad.fallback, bad.reason], [false, 'rules-only', 'schema-mismatch']);
  const boom = await gateway.complete({ payload: p, responseSchema: S, env: ENV, deps: { request: async () => { throw new TypeError('kaputt'); } } });
  assert.deepStrictEqual([boom.ok, boom.fallback], [false, 'rules-only'], 'Provider-Ausfall -> rules-only, kein Throw');
});

test('incidentPayload: hoechstens 20 Incidents, 5 Belege, gekuerzt; keine Logzeilen-Eingabe', () => {
  const many = Array.from({ length: 50 }, (_, i) => ({ scenarioId: 'SN-WEB-001', entityKey: `e${i}`, evidence: Array.from({ length: 30 }, () => 'x'.repeat(1000)) }));
  const p = payload.build(many);
  assert.deepStrictEqual([p.totalIncidents, p.included, p.incidents.length, p.incidents[0].evidence.length, p.incidents[0].evidence[0].length], [50, 20, 20, 5, 200]);
  assert.throws(() => payload.build('logzeile'), TypeError);
  assert.strictEqual(payload.build([{ message: 'keine Incident-Form' }]).incidents.length, 0);
});

test('schema: strenge Pruefung (Typen, Pflichtfelder, keine Zusatzfelder, Grenzen)', () => {
  const S = { type: 'object', required: ['a'], properties: { a: { type: 'integer', minimum: 0, maximum: 5 }, b: { enum: ['x', 'y'] }, c: { type: 'array', maxItems: 2, items: { type: 'string', maxLength: 3 } } }, additionalProperties: false };
  assert.deepStrictEqual(schema.validate({ a: 1, b: 'x', c: ['ab'] }, S), []);
  assert.ok(schema.validate({ a: 9 }, S).length);
  assert.ok(schema.validate({ a: 1.5 }, S).length);
  assert.ok(schema.validate({}, S).length);
  assert.ok(schema.validate({ a: 1, z: 1 }, S).length);
  assert.ok(schema.validate({ a: 1, c: ['a', 'b', 'c'] }, S).length);
  assert.ok(schema.validate({ a: 1, c: ['abcd'] }, S).length);
  assert.strictEqual(schema.parseModelJson('x'.repeat(30000)).ok, false);
});

/* ------------------------------------------------------------------ Sicherheit des Moduls */

test('Gateway und alle KI-Module binden keine Shell, Firewall oder Aktionen ein', () => {
  const dir = path.join(__dirname, '..', 'server', 'lib', 'ai');
  const forbidden = /require\(\s*['"](child_process|node:child_process|\.\.\/(firewall|firewallProvider|blocklist|actions|privilegedHelper|fwCommandQueue|exec|shield|protection|protectionMode|availabilityActions|opnsense|sophos))['"]\s*\)/;
  for (const f of fs.readdirSync(dir)) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    assert.ok(!forbidden.test(src), f);
    assert.ok(!/(?<![.\w])(execSync|spawnSync|execFile|execFileSync|exec|spawn|fork)\s*\(/.test(src.replace(/\/\/.*$/gm, '')), `${f}: keine Prozessausfuehrung`);
  }
});

test('m007: Tabelle ai_usage; Read-only-Modus liest leer und verweigert Schreiben', () => {
  const cols = db.get()._raw.prepare('PRAGMA table_info(ai_usage)').all().map((c) => c.name);
  assert.deepStrictEqual(cols, ['rowid', 'at', 'provider', 'model', 'purpose', 'inputTokens', 'outputTokens', 'costEstimate', 'outcome', 'attempts', 'durationMs']);
  const { execFileSync } = require('child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-m007-'));
  const dbjs = JSON.stringify(path.join(__dirname, '..', 'server', 'lib', 'db.js'));
  execFileSync(process.execPath, ['--no-warnings', '-e', `const d=require(${dbjs}).get(); d.insertAiUsage({at:'2026-12-31T00:00:00.000Z',provider:'openai',purpose:'connection-test',outcome:'ok'}); d._raw.exec('PRAGMA wal_checkpoint(TRUNCATE)'); d._raw.close();`], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '' } });
  const r = JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', `const d=require(${dbjs}).get(); let w; try { d.insertAiUsage({}); w='ERLAUBT'; } catch (e) { w=e.code; } process.stdout.write(JSON.stringify({n:d.listAiUsage({}).length,w}));`], { env: { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_DB_READONLY: '1' }, encoding: 'utf8' }));
  assert.deepStrictEqual(r, { n: 1, w: 'SERVNIX_DB_READONLY' });
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Agent-Handler: Test und Modellabruf ueber die Uebergabe liefern nur Codes', async () => {
  configure();
  const w = require('../server/lib/ai/agentWorker');
  const request = mock({ '/models': models('gpt-test-1', 'gpt-2'), '/chat/completions': openaiChat('{"ok":true}') });
  const h = w.gatewayHandlers({ env: ENV, deps: { request } });
  const t = await h.test({ provider: 'openai' });
  assert.deepStrictEqual([t.ok, t.status, t.modelListed], [true, 'available', true]);
  assert.deepStrictEqual(await h['list-models']({ provider: 'openai' }), { ok: true, count: 2 });
  assert.deepStrictEqual(await h.test({ provider: 'evil' }), { ok: false, reason: 'unknown-provider' });
  assert.ok(!JSON.stringify([t, stateStore.read({ env: ENV })]).includes('GATEWAYTESTKEY'));
});
