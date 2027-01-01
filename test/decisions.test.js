'use strict';

/**
 * Etappe 4 – Freigabe-Workflow Ende-zu-Ende mit echtem Server.
 *
 * Aufbau wie in Produktion: Dashboard laeuft NICHT als root (UID 4242,
 * AUTH_MODE=session), Firewall-Aenderungen gehen ueber die echte
 * Warteschlange (fw-commands.json) an einen Agenten. Der Test-Agent (ebenfalls
 * UID 4242, ohne nftables) bestaetigt bzw. verweigert die Auftraege – so
 * beruehrt der Test nie die Firewall des Rechners. Website, SSH- und Mail-Port
 * sind lokale Test-Dienste, damit Erreichbarkeit und Rollback pruefbar sind.
 *
 * Abgedeckt: Vorschau aendert nichts · ohne Freigabe keine Aktion · Readonly
 * 403 · RBAC/MFA/CSRF · geschuetzte IPs/Ports · Backup · Healthcheck ·
 * Rollback (manuell und automatisch) · Website-Erreichbarkeit · TTL/Ablauf ·
 * Audit ohne Secrets · Copilot-/Provider-Ausfall.
 */

const fs = require('fs');
const os = require('os');
const net = require('net');
const http = require('http');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, before, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const UID = 4242;
// Als root laufen Dashboard und Agent-Attrappe als UID 4242 (wie in Produktion nicht root).
// Ohne root (z. B. GitHub Actions) laufen sie als aktueller Benutzer – ebenfalls nicht root.
const AS_ROOT = process.getuid && process.getuid() === 0;
const AS = AS_ROOT ? { uid: UID, gid: UID } : {};
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-decisions-'));
const CTRL = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-decisions-ctrl-'));
if (AS_ROOT) fs.chownSync(DATA, UID, UID); fs.chmodSync(DATA, 0o2775); fs.chmodSync(CTRL, 0o777);
// Feste Ports unterhalb des ephemeren Bereichs (32768+) und ausserhalb der
// Bereiche anderer Testdateien: sonst kann ein mit listen(0) vergebener Port
// einen festen Port eines parallel laufenden Tests belegen.
const PORT_BASE = 31000 + (process.pid % 400) * 2;
let PORT = PORT_BASE; let BASE = `http://127.0.0.1:${PORT}`;
function freePort(start) {
  return new Promise((resolve, reject) => {
    const tryPort = (p) => {
      if (p > 31999) return reject(new Error('kein freier Port'));
      const srv = net.createServer();
      srv.once('error', () => tryPort(p + 1));
      srv.listen(p, '127.0.0.1', () => srv.close(() => resolve(p)));
    };
    tryPort(start);
  });
}
const PW = { admin: 'AdminPass-Decide-123!', mfa: 'MfaPass-Decide-456!', viewer: 'ViewPass-Decide-789!' };
const ALLOW_IP = '198.51.100.7';
const children = []; const output = []; const responses = []; const usedSecrets = new Set(Object.values(PW));
let website; let sshSrv; let mailSrv; let mfaSecret;
const ports = {};

const ENV = (extra = {}) => {
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (/^(AI_|SERVNIX_|GUARD_|SHIELD_|AVAILABILITY_|SCAN_TARGET|REACHABILITY_|DECISIONS_|PROTECTION_)/.test(k)) delete env[k];
  return { ...env, SERVNIX_DATA_DIR: DATA, SERVNIX_ENV_FILES: path.join(CTRL, 'keine.env'), HOME: CTRL, ...extra };
};

/** Node-Code als Dashboard-Benutzer (UID 4242) ausfuehren, Ausgabe = JSON. */
function as4242(code) {
  const out = execFileSync(process.execPath, ['--no-warnings', '-e', `const L=(m)=>require(${JSON.stringify(path.join(ROOT, 'server', 'lib'))}+'/'+m);(async()=>{${code}})().then((r)=>process.stdout.write(JSON.stringify(r===undefined?null:r)),(e)=>{process.stdout.write(JSON.stringify({__error:e.message}));});`], { ...AS, env: ENV(), cwd: ROOT, encoding: 'utf8', timeout: 30000 });
  const r = JSON.parse(out.trim().split('\n').pop());
  if (r && r.__error) throw new Error(r.__error);
  return r;
}

function startServer(port, env) {
  const child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT, ...AS,
    env: ENV({ PORT: String(port), HOST: '127.0.0.1', RATE_LIMIT_MAX_REQUESTS: '100000', DASHBOARD_MAX_LOGIN_FAILURES: '100000', TRUSTED_PROXIES: '',
      AVAILABILITY_URL: `http://127.0.0.1:${ports.web}/`, SSH_PORT: String(ports.ssh), REACHABILITY_MAIL_PORTS: String(ports.mail),
      GUARD_ALLOWLIST: ALLOW_IP, DECISIONS_AGENT_WAIT_MS: '8000', ...env }),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (d) => output.push(String(d))); child.stderr.on('data', (d) => output.push(String(d)));
  children.push(child);
  return child;
}
async function waitUp(base) {
  for (let i = 0; i < 150; i++) { try { await fetch(base + '/api/health'); return; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  throw new Error(`Server nicht erreichbar:\n${output.join('').slice(-2000)}`);
}

/** Test-Agent: arbeitet die echte Warteschlange ab (Modus ok|fail|hold aus CTRL/mode). */
const AGENT_CODE = `
const fs=require('fs');const L=(m)=>require(${JSON.stringify(path.join(ROOT, 'server', 'lib'))}+'/'+m);
const q=L('fwCommandQueue');const bl=L('blocklist');const C=${JSON.stringify(CTRL)};
setInterval(()=>{let mode='ok';try{mode=fs.readFileSync(C+'/mode','utf8').trim();}catch{}
  if(mode==='hold')return;
  for(const p of q.pending()){const c=q.claim(p.id);if(!c)continue;
    if(c.action==='block-ip'&&fs.existsSync(C+'/break-website-on-block'))fs.writeFileSync(C+'/website-down','1');
    const ok=mode==='ok'||(mode==='fail-block'&&c.action!=='block-ip');
    const r=ok?{ok:true}:{ok:false,error:'Testfehler'};
    if(c.action==='unblock-ip')bl.finalizeQueuedUnblock(c.args[0],r);
    q.complete(c.id,r,ok?'success':'failed');}},80);`;
const setMode = (m) => fs.writeFileSync(path.join(CTRL, 'mode'), m);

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
      for (const v of Object.values(jar)) usedSecrets.add(decodeURIComponent(v));
      const text = await res.text();
      responses.push(text);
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

const readBlocklist = () => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'blocklist.json'), 'utf8')); } catch { return {}; } };
const readQueue = () => { try { return JSON.parse(fs.readFileSync(path.join(DATA, 'fw-commands.json'), 'utf8')); } catch { return []; } };
const fileState = (f) => { try { return fs.readFileSync(path.join(DATA, f), 'utf8'); } catch { return null; } };
async function until(fn, ms = 20000) { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return v; await new Promise((r) => setTimeout(r, 100)); } }
const otp = (offsetSteps = 0) => require('../server/lib/totp').totp(mfaSecret, { time: Date.now() + offsetSteps * 30000 });

let admin; let mfaAdmin; let viewer;

before(async () => {
  // lokale Test-Dienste: Website (umschaltbar), SSH-, Mail-Port
  website = http.createServer((req, res) => { const down = fs.existsSync(path.join(CTRL, 'website-down')); res.statusCode = down ? 503 : 200; res.end(down ? 'down' : 'ok'); });
  // Die Erreichbarkeitspruefung trennt sofort nach dem Verbindungsaufbau -> ECONNRESET ist normal.
  sshSrv = net.createServer((s) => { s.on('error', () => {}); s.end('SSH-2.0-Test\r\n'); });
  mailSrv = net.createServer((s) => { s.on('error', () => {}); s.end('220 test\r\n'); });
  let next = PORT_BASE;
  for (const [srv, k] of [[website, 'web'], [sshSrv, 'ssh'], [mailSrv, 'mail']]) {
    ports[k] = await freePort(next); next = ports[k] + 1;
    await new Promise((r) => srv.listen(ports[k], '127.0.0.1', r));
  }
  PORT = await freePort(next); BASE = `http://127.0.0.1:${PORT}`;
  ports.ro = await freePort(PORT + 1); ports.basic = await freePort(ports.ro + 1);
  setMode('ok');

  const users = as4242(`
    const id=L('identity');const totp=L('totp');
    id.createUser({username:'admin',password:${JSON.stringify(PW.admin)},role:'admin'});
    id.createUser({username:'mfaadmin',password:${JSON.stringify(PW.mfa)},role:'admin'});
    id.createUser({username:'viewer',password:${JSON.stringify(PW.viewer)},role:'readonly'});
    const {secret}=id.beginMfaEnrollment('mfaadmin',{password:${JSON.stringify(PW.mfa)}});
    const r=id.confirmMfa('mfaadmin',totp.totp(secret,{time:Date.now()-30000}));
    const now=new Date().toISOString();
    L('db').get().sentinelUpsertIncident({incidentId:'inc-ssh-1',dedupKey:'SN-SSH-001|203.0.113.80',scenarioId:'SN-SSH-001',entityType:'sourceIp',entityKey:'203.0.113.80',affectedService:'ssh',status:'open',severity:'high',confidence:0.9,firstSeen:now,lastSeen:now,lastDetectedAt:now,detections:1,lastCount:12,peakCount:12,threshold:8,windowSec:600,suppressed:0,evidence:[],confidenceBreakdown:{},recommendation:{type:'block_ip',actionKind:'block_ip',target:'203.0.113.80',auto:false,requiresApproval:true,executable:false,suggestedTtlSeconds:3600,text:'IP sperren',downgrades:[]},details:{},sources:[],createdAt:now,updatedAt:now,closedAt:null,reopenedFrom:null});
    return {secret, recovery:r.recoveryCodes};`);
  mfaSecret = users.secret; usedSecrets.add(mfaSecret);
  for (const c of users.recovery) usedSecrets.add(c);

  const agent = spawn(process.execPath, ['--no-warnings', '-e', AGENT_CODE], { ...AS, env: ENV(), cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  agent.stderr.on('data', (d) => output.push(String(d)));
  children.push(agent);
  startServer(PORT, { AUTH_MODE: 'session' });
  await waitUp(BASE);
  admin = await client().login('admin', PW.admin);
  viewer = await client().login('viewer', PW.viewer);
  const code = otp(); usedSecrets.add(code);
  mfaAdmin = await client().login('mfaadmin', PW.mfa, code);
});

after(() => {
  for (const c of children) { try { c.kill('SIGTERM'); } catch { /* egal */ } }
  for (const s of [website, sshSrv, mailSrv]) { try { s.close(); } catch { /* egal */ } }
  fs.rmSync(DATA, { recursive: true, force: true }); fs.rmSync(CTRL, { recursive: true, force: true });
});

const preview = (c, ip, extra = {}) => c.req('POST', '/api/v1/decisions/preview', { kind: 'block_ip', params: { ip }, ...extra });
const approve = (c, d, extra = {}) => c.req('POST', `/api/v1/decisions/${d.decisionId}/approve`, { approve: true, confirmHash: d.previewHash, password: PW.admin, ...extra });

test('Vorschau zeigt Aenderung, Dienst, Risiko, Offline-Auswirkung, Ablauf, Rollback – und aendert nichts', async () => {
  const before = { bl: fileState('blocklist.json'), q: fileState('fw-commands.json'), actions: (await admin.req('GET', '/api/v1/actions')).json.actions.length };
  const r = await preview(admin, '203.0.113.10', { ttlSeconds: 1800 });
  assert.strictEqual(r.status, 201, r.text);
  const d = r.json;
  assert.strictEqual(d.status, 'proposed'); assert.strictEqual(d.approvable, true);
  const p = d.preview;
  assert.match(p.change, /203\.0\.113\.10 wird fuer 30 min gesperrt/);
  assert.match(p.service, /nftables/);
  assert.strictEqual(p.risk, 'low'); assert.ok(p.riskText);
  assert.deepStrictEqual({ w: p.offlineImpact.website, d: p.offlineImpact.dashboard, s: p.offlineImpact.ssh, m: p.offlineImpact.mail }, { w: false, d: false, s: false, m: false });
  assert.strictEqual(p.ttlSeconds, 1800); assert.ok(Date.parse(p.expiresIfApprovedNow) > Date.now());
  assert.strictEqual(p.rollback.available, true); assert.ok(p.rollback.automatic && p.rollback.onExpiry && p.rollback.manual);
  assert.ok(p.backup); assert.ok(p.healthchecks.length >= 4);
  assert.strictEqual(p.auto, false); assert.strictEqual(p.requiresApproval, true);
  assert.match(d.previewHash, /^[0-9a-f]{64}$/);
  assert.strictEqual(fileState('blocklist.json'), before.bl, 'Blockliste unveraendert');
  assert.strictEqual(fileState('fw-commands.json'), before.q, 'Firewall-Warteschlange unveraendert');
  assert.strictEqual((await admin.req('GET', '/api/v1/actions')).json.actions.length, before.actions, 'keine Aktion angelegt');
});

test('Ohne ausdrueckliche Freigabe passiert nichts (kein Klick-Flag, kein/falsches Passwort, falscher Hash, Legacy-Apply)', async () => {
  const d = (await preview(admin, '203.0.113.11')).json;
  const snap = () => [fileState('blocklist.json'), fileState('fw-commands.json')];
  const s0 = snap();
  const base = `/api/v1/decisions/${d.decisionId}/approve`;
  assert.strictEqual((await admin.req('POST', base, { confirmHash: d.previewHash, password: PW.admin })).json.error, 'explicit-approval-required');
  assert.strictEqual((await admin.req('POST', base, { approve: true, confirmHash: d.previewHash })).status, 401);
  assert.strictEqual((await admin.req('POST', base, { approve: true, confirmHash: d.previewHash, password: 'falsch-falsch' })).json.error, 'reauth-failed');
  const mm = await admin.req('POST', base, { approve: true, confirmHash: 'f'.repeat(64), password: PW.admin });
  assert.strictEqual(mm.status, 409); assert.strictEqual(mm.json.error, 'preview-mismatch');
  const legacy = await admin.req('POST', '/api/v1/actions/apply', { kind: 'block_ip', params: { ip: '203.0.113.11' } });
  assert.strictEqual(legacy.status, 409); assert.strictEqual(legacy.json.error, 'approval-required');
  const lock = await admin.req('POST', '/api/v1/actions/apply', { kind: 'emergency_lockdown', params: {} });
  assert.strictEqual(lock.status, 409, 'kein Emergency-Lockdown ueber die Aktions-API');
  assert.deepStrictEqual(snap(), s0);
  assert.strictEqual((await admin.req('GET', `/api/v1/decisions/${d.decisionId}`)).json.status, 'proposed');
  assert.ok(!readBlocklist()['203.0.113.11']);
});

test('RBAC und CSRF: readonly-Rolle, ohne Anmeldung, ohne CSRF-Token, fremder Origin -> abgewiesen', async () => {
  const d = (await preview(admin, '203.0.113.12')).json;
  assert.strictEqual((await viewer.req('POST', '/api/v1/decisions/preview', { kind: 'block_ip', params: { ip: '203.0.113.13' } })).status, 403);
  assert.strictEqual((await viewer.req('POST', `/api/v1/decisions/${d.decisionId}/approve`, { approve: true, confirmHash: d.previewHash, password: PW.viewer })).status, 403);
  assert.strictEqual((await viewer.req('GET', '/api/v1/decisions')).status, 200, 'Lesen darf jede Rolle');
  const anon = await fetch(`${BASE}/api/v1/decisions/preview`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: BASE }, body: '{}' });
  assert.strictEqual(anon.status, 401);
  assert.strictEqual((await admin.req('POST', `/api/v1/decisions/${d.decisionId}/approve`, { approve: true, confirmHash: d.previewHash, password: PW.admin }, { csrf: false })).status, 403);
  assert.strictEqual((await admin.req('POST', `/api/v1/decisions/${d.decisionId}/approve`, { approve: true, confirmHash: d.previewHash, password: PW.admin }, { origin: 'https://evil.example' })).status, 403);
  assert.strictEqual((await admin.req('GET', `/api/v1/decisions/${d.decisionId}`)).json.status, 'proposed');
});

test('Geschuetzte IPs (Allowlist, LAN, Loopback, Admin) und Ports (SSH, Dashboard, 80/443, Mail) werden nie Ziel', async () => {
  for (const [ip, code] of [[ALLOW_IP, 'allowlist'], ['192.168.1.20', 'private-lan-loopback'], ['10.0.0.5', 'private-lan-loopback'], ['127.0.0.1', 'admin-ip'], ['fd00::1', 'private-lan-loopback']]) {
    const r = await preview(admin, ip);
    assert.strictEqual(r.status, 201, r.text);
    assert.strictEqual(r.json.status, 'blocked', ip); assert.strictEqual(r.json.approvable, false);
    assert.ok(r.json.guard.codes.includes(code), `${ip}: ${r.json.guard.codes}`);
    const a = await approve(admin, r.json);
    assert.strictEqual(a.status, 409, `${ip} darf nicht freigegeben werden`);
  }
  for (const kind of ['close_port', 'emergency_lockdown', 'tighten_ratelimit', 'stop_process']) {
    const r = await admin.req('POST', '/api/v1/decisions/preview', { kind, params: { ip: '203.0.113.14' } });
    assert.strictEqual(r.status, 400); assert.strictEqual(r.json.error, 'kind-not-allowed', kind);
  }
  for (const port of [22, ports.ssh, PORT, 80, 443, 25, 465, 587, 993, 995, 143, 110]) {
    const r = await admin.req('POST', '/api/v1/actions/apply', { kind: 'close_port', params: { port, proto: 'tcp' } });
    assert.strictEqual(r.status, 400, `Port ${port}`); assert.strictEqual(r.json.blocked, true, `Port ${port} geschuetzt`);
  }
  const list = (await admin.req('GET', '/api/v1/decisions')).json.protectedPorts;
  for (const p of [22, 80, 443, 25, 587, 993, PORT, ports.ssh]) assert.ok(list.includes(p), `geschuetzt: ${p}`);
  assert.ok(!readBlocklist()[ALLOW_IP] && !readBlocklist()['192.168.1.20']);
});

test('Freigabe: Backup vorher, Ausfuehrung ueber den Agenten, Healthchecks + Erreichbarkeit ok, Ablaufzeit gesetzt, keine Doppel-Ausfuehrung', async () => {
  const d = (await preview(admin, '203.0.113.20', { ttlSeconds: 600 })).json;
  const r = await approve(admin, d, { reason: 'SSH-Bruteforce bestaetigt' });
  assert.strictEqual(r.status, 200, r.text);
  const a = r.json;
  assert.strictEqual(a.status, 'applied', JSON.stringify(a.healthchecks));
  assert.strictEqual(a.approvedBy, 'admin');
  assert.deepStrictEqual({ ip: a.backup.ip, was: a.backup.wasBlocked }, { ip: '203.0.113.20', was: false }, 'Backup vor der Aenderung');
  assert.ok(a.history.findIndex((h) => h.event === 'backup-saved') < a.history.findIndex((h) => h.event === 'applied'));
  for (const c of ['admin-ip', 'firewall-agent', 'reachability']) assert.ok(a.healthchecks.find((h) => h.check === c && h.ok), `Healthcheck ${c}`);
  assert.strictEqual(a.agentPending, false);
  for (const k of ['website', 'dashboard', 'ssh']) { assert.strictEqual(a.reachability.before[k].status, 'ok', k); assert.strictEqual(a.reachability.after[k].status, 'ok', k); }
  assert.strictEqual(a.reachability.after.mail[ports.mail].status, 'ok');
  const exp = Date.parse(a.expiresAt) - Date.now();
  assert.ok(exp > 500 * 1000 && exp <= 600 * 1000, `Ablauf in ~10 min (${exp})`);
  assert.ok(readBlocklist()['203.0.113.20']);
  assert.ok(readQueue().some((c) => c.action === 'block-ip' && c.args[0] === '203.0.113.20' && c.status === 'success'));
  const again = await approve(admin, d);
  assert.strictEqual(again.status, 409); assert.strictEqual(again.json.error, 'not-approvable');
  assert.strictEqual(readQueue().filter((c) => c.action === 'block-ip' && c.args[0] === '203.0.113.20').length, 1, 'genau einmal ausgefuehrt');
});

test('MFA: ohne Code abgewiesen, mit gueltigem Code freigegeben, wiederverwendeter Code abgewiesen', async () => {
  const d1 = (await preview(mfaAdmin, '203.0.113.30')).json;
  const no = await approve(mfaAdmin, d1, { password: PW.mfa });
  assert.strictEqual(no.status, 403); assert.strictEqual(no.json.error, 'mfa-required');
  const code = otp(1); usedSecrets.add(code);
  const ok = await approve(mfaAdmin, d1, { password: PW.mfa, mfa: code });
  assert.strictEqual(ok.status, 200, ok.text); assert.strictEqual(ok.json.status, 'applied');
  const d2 = (await preview(mfaAdmin, '203.0.113.31')).json;
  const replay = await approve(mfaAdmin, d2, { password: PW.mfa, mfa: code });
  assert.strictEqual(replay.status, 401); assert.strictEqual(replay.json.error, 'mfa-replay');
  assert.ok(!readBlocklist()['203.0.113.31']);
});

test('Manuelles Rollback (Re-Auth) nimmt die Sperre ueber den Agenten zurueck; zweites Rollback abgewiesen', async () => {
  const d = (await preview(admin, '203.0.113.40')).json;
  assert.strictEqual((await approve(admin, d)).json.status, 'applied');
  assert.strictEqual((await admin.req('POST', `/api/v1/decisions/${d.decisionId}/rollback`, {})).status, 401, 'Rollback nur mit Re-Auth');
  const r = await admin.req('POST', `/api/v1/decisions/${d.decisionId}/rollback`, { password: PW.admin });
  assert.strictEqual(r.status, 200, r.text); assert.strictEqual(r.json.status, 'rolledback'); assert.strictEqual(r.json.rolledBackBy, 'admin');
  assert.ok(await until(() => !readBlocklist()['203.0.113.40']), 'Agent hat entsperrt');
  assert.ok(readQueue().some((c) => c.action === 'unblock-ip' && c.args[0] === '203.0.113.40' && c.status === 'success'));
  assert.strictEqual((await admin.req('POST', `/api/v1/decisions/${d.decisionId}/rollback`, { password: PW.admin })).status, 409);
});

test('Website faellt nach der Aenderung aus -> Healthcheck schlaegt fehl -> automatisches Rollback', async () => {
  fs.writeFileSync(path.join(CTRL, 'break-website-on-block'), '1');
  try {
    const d = (await preview(admin, '203.0.113.50')).json;
    const r = await approve(admin, d);
    assert.strictEqual(r.status, 200, r.text);
    assert.strictEqual(r.json.status, 'rolledback');
    assert.match(r.json.rollbackReason, /website/);
    assert.strictEqual(r.json.reachability.before.website.status, 'ok');
    assert.strictEqual(r.json.reachability.after.website.status, 'down');
    assert.ok(r.json.history.some((h) => h.event === 'auto-rollback'));
    assert.ok(await until(() => !readBlocklist()['203.0.113.50']), 'Sperre zurueckgenommen');
  } finally {
    fs.rmSync(path.join(CTRL, 'break-website-on-block'), { force: true }); fs.rmSync(path.join(CTRL, 'website-down'), { force: true });
  }
});

test('Agent meldet Fehler -> automatisches Rollback; Agent antwortet nicht -> ehrlich "ausstehend"', async () => {
  setMode('fail-block');
  try {
    const d = (await preview(admin, '203.0.113.51')).json;
    const r = await approve(admin, d);
    assert.strictEqual(r.json.status, 'rolledback', r.text);
    assert.match(r.json.rollbackReason, /Agent-Auftrag failed/);
    assert.ok(await until(() => !readBlocklist()['203.0.113.51']));
  } finally { setMode('ok'); }
  setMode('hold');
  try {
    const d = (await preview(admin, '203.0.113.52')).json;
    const r = await approve(admin, d);
    assert.strictEqual(r.json.status, 'applied');
    assert.strictEqual(r.json.agentPending, true, 'nftables noch nicht bestaetigt - wird angezeigt');
  } finally { setMode('ok'); }
});

test('TTL: abgelaufene Sperre wird automatisch zurueckgenommen (sweepExpired), Status "expired"', async () => {
  const d = (await preview(admin, '203.0.113.60', { ttlSeconds: 300 })).json;
  const a = (await approve(admin, d)).json;
  assert.strictEqual(a.status, 'applied');
  assert.ok(readBlocklist()['203.0.113.60']);
  // Ablauf vorziehen und den Sweep des Agenten ausfuehren (als Dashboard-Benutzer, keine Root-Dateien)
  const sweep = as4242(`const db=L('db').get();db._raw.prepare('UPDATE actions SET expiresAt=? WHERE actionId=?').run(new Date(Date.now()-1000).toISOString(),${JSON.stringify(a.actionId)});return await L('actions').sweepExpired();`);
  assert.ok(sweep.actionIds.includes(a.actionId), JSON.stringify(sweep));
  assert.ok(await until(() => !readBlocklist()['203.0.113.60']), 'Agent hat nach Ablauf entsperrt');
  const v = (await admin.req('GET', `/api/v1/decisions/${d.decisionId}`)).json;
  assert.strictEqual(v.status, 'expired');
  assert.strictEqual((await admin.req('POST', `/api/v1/decisions/${d.decisionId}/rollback`, { password: PW.admin })).status, 409);
});

test('Vorher bereits gesperrte IP: Rollback entfernt die fremde Sperre nicht (Backup)', async () => {
  as4242(`return await L('blocklist').blockIp('203.0.113.70','manuell vorher','manual');`);
  await until(() => readQueue().some((c) => c.args[0] === '203.0.113.70' && c.status === 'success'));
  const d = (await preview(admin, '203.0.113.70')).json;
  assert.strictEqual(d.preview.alreadyBlocked, true);
  const a = (await approve(admin, d)).json;
  assert.strictEqual(a.status, 'applied'); assert.strictEqual(a.backup.wasBlocked, true);
  const r = await admin.req('POST', `/api/v1/decisions/${d.decisionId}/rollback`, { password: PW.admin });
  assert.strictEqual(r.json.status, 'rolledback');
  await new Promise((res) => setTimeout(res, 400));
  assert.ok(readBlocklist()['203.0.113.70'], 'vorher vorhandene Sperre bleibt bestehen');
});

test('Copilot-/Provider-Ausfall: regelbasierter Vorschlag bleibt nutzbar, nichts wird erzeugt oder ausgefuehrt', async () => {
  const before = { q: fileState('fw-commands.json'), n: (await admin.req('GET', '/api/v1/decisions')).json.decisions.length };
  const s = await admin.req('GET', '/api/v1/decisions/incidents/inc-ssh-1/suggestions');
  assert.strictEqual(s.status, 200, s.text);
  assert.deepStrictEqual(s.json.copilot, { available: false, reason: 'no-analysis' });
  assert.strictEqual(s.json.rules.type, 'block_ip');
  assert.deepStrictEqual(s.json.proposal.params, { ip: '203.0.113.80' }); assert.strictEqual(s.json.proposal.source, 'sentinel');
  assert.strictEqual(s.json.auto, false);
  // Copilot-Analyse vorhanden, schlaegt eine ANDERE IP vor: Ziel bleibt die Regel-IP
  as4242(`L('db').get().insertCopilotAnalysis({analysisId:'an-1',incidentId:'inc-ssh-1',at:new Date().toISOString(),status:'ok',source:'ai',provider:'openai',model:'m',result:{recommendedNextStep:{type:'block_ip',target:'203.0.113.99'},confidence:0.5}});`);
  const s2 = (await admin.req('GET', '/api/v1/decisions/incidents/inc-ssh-1/suggestions')).json;
  assert.strictEqual(s2.copilot.available, true); assert.strictEqual(s2.proposal.params.ip, '203.0.113.80');
  assert.strictEqual(fileState('fw-commands.json'), before.q);
  assert.strictEqual((await admin.req('GET', '/api/v1/decisions')).json.decisions.length, before.n, 'Vorschlaege legen keine Entscheidung an');
  const p = await preview(admin, s2.proposal.params.ip, { incidentId: 'inc-ssh-1', analysisId: 'an-1', source: 'copilot' });
  assert.strictEqual(p.status, 201); assert.match(p.json.preview.service, /ssh/);
  assert.strictEqual(p.json.status, 'proposed', 'nur Vorschau, keine Ausfuehrung');
});

test('Readonly-Modus (SERVNIX_DB_READONLY=1): alle Schreibaktionen 403, Lesen weiter moeglich', async () => {
  const d = (await preview(admin, '203.0.113.90')).json;
  const port = ports.ro; const base = `http://127.0.0.1:${port}`;
  startServer(port, { AUTH_MODE: 'session', SERVNIX_DB_READONLY: '1' });
  await waitUp(base);
  const ro = await client(base).login('admin', PW.admin);
  for (const [m, p, b] of [
    ['POST', '/api/v1/decisions/preview', { kind: 'block_ip', params: { ip: '203.0.113.91' } }],
    ['POST', `/api/v1/decisions/${d.decisionId}/approve`, { approve: true, confirmHash: d.previewHash, password: PW.admin }],
    ['POST', `/api/v1/decisions/${d.decisionId}/reject`, {}],
    ['POST', `/api/v1/decisions/${d.decisionId}/rollback`, { password: PW.admin }],
    ['POST', '/api/v1/actions/apply', { kind: 'block_ip', params: { ip: '203.0.113.91' } }],
    ['POST', '/api/v1/actions/preview', { kind: 'block_ip', params: { ip: '203.0.113.91' } }],
  ]) {
    const r = await ro.req(m, p, b);
    assert.strictEqual(r.status, 403, `${m} ${p}: ${r.text}`);
  }
  assert.strictEqual((await ro.req('GET', '/api/v1/decisions')).status, 200);
  assert.ok(!readBlocklist()['203.0.113.90'] && !readBlocklist()['203.0.113.91']);
});

test('Basic-Modus: Freigabe-Workflow nicht verfuegbar (403), Lesen moeglich', async () => {
  const port = ports.basic; const base = `http://127.0.0.1:${port}`;
  startServer(port, { AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '' });
  await waitUp(base);
  const r = await fetch(`${base}/api/v1/decisions/preview`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'block_ip', params: { ip: '203.0.113.92' } }) });
  assert.strictEqual(r.status, 403); assert.strictEqual((await r.json()).error, 'decisions-require-session-mode');
  assert.strictEqual((await fetch(`${base}/api/v1/decisions`)).status, 200);
});

test('Ablehnen und abgelaufene Vorschau: keine Aktion', async () => {
  const d = (await preview(admin, '203.0.113.93')).json;
  const r = await admin.req('POST', `/api/v1/decisions/${d.decisionId}/reject`, {});
  assert.strictEqual(r.json.status, 'rejected');
  assert.strictEqual((await approve(admin, d)).status, 409);
  assert.ok(!readBlocklist()['203.0.113.93']);
});

test('Vollstaendiges Audit ohne Secrets (Passwoerter, MFA-/Recovery-Codes, TOTP-Secret, Session-/CSRF-Cookies)', async () => {
  const ev = (await admin.req('GET', '/api/v1/events?limit=2000')).json;
  const events = Array.isArray(ev) ? ev : (ev.events || []);
  const types = new Set(events.filter((e) => e.source === 'decisions').map((e) => e.type));
  for (const t of ['decision-proposed', 'decision-blocked', 'decision-approved', 'decision-applied', 'decision-auto-rollback', 'decision-rollback', 'decision-rejected', 'decision-reauth-failure']) assert.ok(types.has(t), `Audit-Event ${t} fehlt (${[...types].join(', ')})`);
  const applied = events.find((e) => e.type === 'decision-applied');
  assert.ok(applied.evidence.some((x) => /^decision=/.test(x)) && applied.evidence.some((x) => /^user=/.test(x)) && applied.evidence.some((x) => /^target=/.test(x)));
  await new Promise((r) => setTimeout(r, 300));
  // Ausgenommen sind nur die Anmeldedaten-Speicher selbst (0600, kein Log/Audit):
  // identity.json (Passwort-Hashes, MFA-Secret) und sessions.json (Sitzungen).
  const CREDENTIAL_STORES = new Set(['identity.json', 'sessions.json']);
  const blobs = [['server-log', output.join('')], ['http-responses', responses.join('\n')]];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile() && !CREDENTIAL_STORES.has(e.name)) blobs.push([path.relative(DATA, p), fs.readFileSync(p).toString('latin1')]); } };
  walk(DATA);
  const secrets = [...usedSecrets].filter((s) => s && s.length >= 6);
  assert.ok(secrets.length >= 8, 'Secrets gesammelt');
  for (const s of secrets) for (const [name, b] of blobs) assert.ok(!b.includes(s), `Secret ${s.slice(0, 3)}… gefunden in ${name}`);
});
