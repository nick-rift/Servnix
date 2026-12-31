'use strict';

/**
 * Phase 1e – lesende Intelligence-API (/api/v1/intelligence/*) gegen einen
 * ECHT gestarteten Dashboard-Server:
 *   - 401 ohne Anmeldung (Session-Modus und Basic-Modus mit Passwort)
 *   - Readonly-Rolle darf lesen
 *   - echte Empty States auf frischer Datenbank (nichts Gruenes, keine Fake-Daten)
 *   - Daten eines echten Sentinel-Laufs werden korrekt ausgeliefert
 *   - es gibt KEINE Schreibendpunkte; Blockliste/Aktionen/Incidents bleiben gleich
 *   - keine Secrets in Antworten, keine KI-Anbindung
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-intel-api-'));
process.env.SERVNIX_DATA_DIR = DATA;
delete process.env.SERVNIX_DB_READONLY;

const identity = require('../server/lib/identity');
const { hashPassword } = require('../server/lib/auth');

const PORT_SESSION = 42000 + (process.pid % 3000);
const PORT_BASIC = PORT_SESSION + 3001;
const children = [];

function startServer(port, env) {
  const child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', SERVNIX_DATA_DIR: DATA, SERVNIX_DB_READONLY: '',
      RATE_LIMIT_MAX_REQUESTS: '100000', ...env },
    stdio: ['ignore', 'ignore', 'ignore'],
  });
  children.push(child);
  return child;
}

async function waitUp(base) {
  for (let i = 0; i < 100; i++) {
    try { await fetch(base + '/api/health'); return; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error(`Server unter ${base} nicht erreichbar`);
}

after(() => { for (const c of children) { try { c.kill('SIGTERM'); } catch { /* egal */ } } });

const SESSION = `http://127.0.0.1:${PORT_SESSION}`;
const BASIC = `http://127.0.0.1:${PORT_BASIC}`;

const ENDPOINTS = [
  '/api/v1/intelligence/status',
  '/api/v1/intelligence/scenarios',
  '/api/v1/intelligence/scenarios/SN-SSH-001',
  '/api/v1/intelligence/incidents',
  '/api/v1/intelligence/incidents/unbekannt',
  '/api/v1/intelligence/runs',
];

async function get(base, p, headers = {}) {
  const r = await fetch(base + p, { headers });
  const text = await r.text();
  let body = null; try { body = JSON.parse(text); } catch { body = text; }
  return { status: r.status, body, text };
}

async function login(username, password) {
  const r = await fetch(SESSION + '/api/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Origin: SESSION },
    body: JSON.stringify({ username, password }),
  });
  assert.strictEqual(r.status, 200, `Login ${username} fehlgeschlagen`);
  const jar = r.headers.getSetCookie().map((c) => c.split(';')[0]);
  const csrf = (jar.find((c) => c.startsWith('sv_csrf=')) || '').split('=')[1] || '';
  return { cookie: jar.join('; '), csrf };
}

let admin;
let viewer;

test('Setup: Server im Session-Modus (fail-closed) mit Admin und Readonly-Benutzer', async () => {
  identity.createUser({ username: 'admin', password: 'adminPass123!', role: 'admin' });
  identity.createUser({ username: 'viewer', password: 'viewerPass123!', role: 'readonly' });
  startServer(PORT_SESSION, { AUTH_MODE: 'session' });
  await waitUp(SESSION);
  admin = await login('admin', 'adminPass123!');
  viewer = await login('viewer', 'viewerPass123!');
});

/* ------------------------------------------------------------------ 401 */

test('401: ohne Anmeldung liefert jeder Intelligence-Endpunkt 401 und keine Daten', async () => {
  for (const p of ENDPOINTS) {
    const r = await get(SESSION, p);
    assert.strictEqual(r.status, 401, `${p} -> ${r.status}`);
    assert.ok(!/SN-SSH-001|rules-only|incidents/.test(r.text), `${p} darf ohne Anmeldung nichts preisgeben`);
  }
});

test('401: auch eine ungueltige/gefaelschte Session wird abgewiesen', async () => {
  const r = await get(SESSION, '/api/v1/intelligence/status', { Cookie: 'sv_session=gefaelscht; sv_csrf=x' });
  assert.strictEqual(r.status, 401);
});

/* ------------------------------------------------------------------ Empty States */

test('Empty State: frische Datenbank – Status ehrlich ohne Lauf, nichts Gruenes, keine KI', async () => {
  const r = await get(SESSION, '/api/v1/intelligence/status', { Cookie: viewer.cookie });
  assert.strictEqual(r.status, 200);
  const s = r.body;
  assert.strictEqual(s.mode, 'rules-only');
  assert.strictEqual(s.lastRun, null);
  assert.strictEqual(s.stale, null);
  assert.match(s.note, /Noch kein Sentinel-Lauf/);
  assert.deepStrictEqual(s.sources, {});
  assert.strictEqual(s.incidents.open, 0);
  assert.strictEqual(s.autoActions, false);
  assert.strictEqual(s.recommendationsRequireApproval, true);
  assert.strictEqual(s.ai.status, 'not_implemented');
});

test('Empty State: Katalog zeigt alle 16 Scenarios als "unknown" mit Grund – nicht als aktiv', async () => {
  const r = await get(SESSION, '/api/v1/intelligence/scenarios', { Cookie: viewer.cookie });
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.body.mode, 'rules-only');
  assert.strictEqual(r.body.scenarios.length, 16);
  for (const sc of r.body.scenarios) {
    assert.strictEqual(sc.status, 'unknown', sc.id);
    assert.match(sc.statusReason, /Noch kein Sentinel-Lauf/);
    assert.ok(Array.isArray(sc.allowedResponse) && sc.rollback, sc.id);
  }
});

test('Empty State: keine Incidents, keine Laeufe – leere Listen statt erfundener Daten', async () => {
  const inc = await get(SESSION, '/api/v1/intelligence/incidents', { Cookie: viewer.cookie });
  assert.strictEqual(inc.status, 200);
  assert.deepStrictEqual(inc.body.incidents, []);
  const runs = await get(SESSION, '/api/v1/intelligence/runs', { Cookie: viewer.cookie });
  assert.strictEqual(runs.status, 200);
  assert.deepStrictEqual(runs.body.runs, []);
});

test('Fehlerfaelle: unbekannte IDs -> 404, ungueltige Eingaben -> 400', async () => {
  const c = { Cookie: viewer.cookie };
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/incidents/gibt-es-nicht', c)).status, 404);
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/scenarios/SN-XYZ-999', c)).status, 404);
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/scenarios/%3Cscript%3E', c)).status, 400);
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/incidents/..%2F..%2Fetc', c)).status, 400);
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/incidents?status=geloescht', c)).status, 400);
  assert.strictEqual((await get(SESSION, '/api/v1/intelligence/incidents?scenarioId=DROP', c)).status, 400);
});

/* ------------------------------------------------------------------ Echte Daten */

const SECRET = ['sk-proj', 'TEST', 'NOT', 'A', 'REAL', 'KEY', 'INTEL'].join('-');

test('Daten: Ergebnisse eines echten Sentinel-Laufs werden vollstaendig und lesend ausgeliefert', async () => {
  // Echter Lauf (wie der Agent) in denselben Datenordner – mit Angriff im Access-Log.
  const sentinel = require('../server/lib/sentinel');
  const log = path.join(DATA, 'access.log');
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const clf = (t) => { const d = new Date(t); const p = (n) => String(n).padStart(2, '0'); return `${p(d.getUTCDate())}/${months[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`; };
  const now = Date.now();
  fs.writeFileSync(log, Array.from({ length: 25 }, (_, i) => `203.0.113.90 - - [${clf(now - i * 4000)}] "GET /.env?token=${SECRET} HTTP/1.1" 404 10 "-" "nikto"`).join('\n') + '\n');
  const res = await sentinel.runOnce({
    now, env: { SENTINEL_NGINX_ACCESS_LOGS: log, SENTINEL_AUTH_LOGS: path.join(DATA, 'fehlt.log'), AUTH_MODE: 'basic' },
    deps: {
      run: async () => ({ ok: false, stdout: '', stderr: 'n/a' }), commandExists: async () => false, fs,
      events: { list: () => [] }, network: { connections: async () => ({ available: false }) },
      baseline: { diff: async () => ({ hasBaseline: false, categories: {} }) }, checks: {},
    },
    state: { cache: {} }, isAllowlisted: () => false, selfIps: [],
  });
  assert.ok(res.run.opened > 0);

  const c = { Cookie: viewer.cookie };
  const st = (await get(SESSION, '/api/v1/intelligence/status', c)).body;
  assert.ok(st.lastRun && st.lastRun.runId === res.run.runId);
  assert.strictEqual(st.incidents.open, res.run.opened);
  assert.strictEqual(st.sources.nginx.status, 'available');

  const list = (await get(SESSION, '/api/v1/intelligence/incidents?status=open', c)).body.incidents;
  assert.strictEqual(list.length, res.run.opened);
  for (const i of list) {
    assert.strictEqual(typeof i.active, 'boolean');
    assert.strictEqual(i.recommendation.auto, false);
  }
  const one = (await get(SESSION, `/api/v1/intelligence/incidents/${list[0].incidentId}`, c)).body;
  assert.strictEqual(one.incident.incidentId, list[0].incidentId);
  assert.ok(Array.isArray(one.incident.evidence) || typeof one.incident.evidence === 'object');
  assert.strictEqual(one.scenario.id, one.incident.scenarioId);
  assert.notStrictEqual(one.scenario.status, 'unknown', 'nach einem Lauf ist der Scenario-Status bekannt');

  const filtered = (await get(SESSION, '/api/v1/intelligence/incidents?scenarioId=SN-WEB-004', c)).body.incidents;
  assert.ok(filtered.length >= 1 && filtered.every((i) => i.scenarioId === 'SN-WEB-004'));
  const runs = (await get(SESSION, '/api/v1/intelligence/runs?limit=5', c)).body.runs;
  assert.strictEqual(runs[0].runId, res.run.runId);
});

test('Keine Secrets in API-Antworten', async () => {
  const c = { Cookie: viewer.cookie };
  for (const p of ['/api/v1/intelligence/status', '/api/v1/intelligence/incidents', '/api/v1/intelligence/runs']) {
    const r = await get(SESSION, p, c);
    assert.ok(!r.text.includes(SECRET), `${p} enthaelt ein Secret`);
  }
});

/* ------------------------------------------------------------------ Readonly + keine Schreibwege */

test('Readonly-Rolle darf alle Intelligence-Endpunkte lesen', async () => {
  for (const p of ENDPOINTS) {
    const r = await get(SESSION, p, { Cookie: viewer.cookie });
    assert.ok([200, 404].includes(r.status), `${p} -> ${r.status}`);
  }
});

test('Keine Schreibwege: POST/PUT/PATCH/DELETE existieren nicht – auch nicht fuer Admin mit gueltigem CSRF-Token', async () => {
  const snapshot = async () => JSON.stringify([
    (await get(SESSION, '/api/v1/blocklist', { Cookie: admin.cookie })).body,
    (await get(SESSION, '/api/v1/actions', { Cookie: admin.cookie })).body,
    (await get(SESSION, '/api/v1/intelligence/incidents?limit=500', { Cookie: admin.cookie })).body,
  ]);
  const before = await snapshot();
  const list = (await get(SESSION, '/api/v1/intelligence/incidents', { Cookie: admin.cookie })).body.incidents;
  const id = list.length ? list[0].incidentId : 'x';
  const targets = [
    '/api/v1/intelligence/status', '/api/v1/intelligence/incidents', `/api/v1/intelligence/incidents/${id}`,
    `/api/v1/intelligence/incidents/${id}/status`, `/api/v1/intelligence/incidents/${id}/apply`,
    '/api/v1/intelligence/scenarios/SN-SSH-001', '/api/v1/intelligence/runs', '/api/v1/intelligence/analyze',
  ];
  for (const p of targets) {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const r = await fetch(SESSION + p, {
        method, headers: { 'Content-Type': 'application/json', Origin: SESSION, Cookie: admin.cookie, 'X-CSRF-Token': admin.csrf },
        body: JSON.stringify({ status: 'resolved', kind: 'block_ip', params: { ip: '203.0.113.90' } }),
      });
      assert.strictEqual(r.status, 404, `${method} ${p} -> ${r.status} (es darf keinen Schreibendpunkt geben)`);
    }
  }
  assert.strictEqual(await snapshot(), before, 'Blockliste, Aktionen und Incidents muessen unveraendert sein');
});

test('Readonly-Rolle: Schreibversuche werden zusaetzlich von RBAC abgewiesen (403)', async () => {
  const r = await fetch(SESSION + '/api/v1/intelligence/incidents', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Origin: SESSION, Cookie: viewer.cookie, 'X-CSRF-Token': viewer.csrf }, body: '{}',
  });
  assert.strictEqual(r.status, 403);
});

/* ------------------------------------------------------------------ Basic-Modus */

test('401 auch im Basic-Modus (mit Passwort): ohne Zugangsdaten nichts, mit Zugangsdaten lesbar', async () => {
  startServer(PORT_BASIC, { AUTH_MODE: 'basic', DASHBOARD_USER: 'admin', DASHBOARD_PASSWORD_HASH: hashPassword('basicPass123!') });
  await waitUp(BASIC);
  for (const p of ENDPOINTS) assert.strictEqual((await get(BASIC, p)).status, 401, p);
  const auth = { Authorization: 'Basic ' + Buffer.from('admin:basicPass123!').toString('base64') };
  const ok = await get(BASIC, '/api/v1/intelligence/status', auth);
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.body.mode, 'rules-only');
  const wrong = await get(BASIC, '/api/v1/intelligence/status', { Authorization: 'Basic ' + Buffer.from('admin:falsch').toString('base64') });
  assert.strictEqual(wrong.status, 401);
});

/* ------------------------------------------------------------------ Statisch */

test('Statisch: der Intelligence-Block in server/index.js enthaelt nur GET-Routen und keine KI-/Aktions-Aufrufe', () => {
  const src = fs.readFileSync(path.join(ROOT, 'server', 'index.js'), 'utf8');
  const start = src.indexOf('// --- API v1: Servnix Intelligence');
  assert.ok(start > 0, 'Intelligence-Block nicht gefunden');
  const rest = src.slice(start + 10);
  const end = rest.indexOf('// --- API v1:');
  const block = rest.slice(0, end > 0 ? end : undefined);
  const routes = [...block.matchAll(/app\.(get|post|put|patch|delete|use|all)\(\s*'([^']+)'/g)];
  assert.ok(routes.length >= 6);
  for (const [, method, p] of routes) {
    assert.strictEqual(method, 'get', `${p} ist kein GET-Endpunkt`);
    assert.ok(p.startsWith('/api/v1/intelligence/'), p);
  }
  assert.ok(!/actions\.apply|blockIp|\.engage\(|fwCommandQueue|servnix-firewall|openai|anthropic|ollama|fetch\(/i.test(block),
    'der Intelligence-Block darf keine Aktions-, Firewall- oder KI-Aufrufe enthalten');
});
