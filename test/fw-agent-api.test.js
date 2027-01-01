'use strict';
// Agent-Snapshot (auch nach Neustart, wendet nie etwas an), Warteschlangen-Befehle,
// Dashboard-API der Vorpruefung (Freigabe nur mit Re-Auth) und Lockdown-Bestaetigung.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const express = require('express');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-fwagent-'));
const saved = { ...process.env };
before(() => { process.env.SERVNIX_DATA_DIR = path.join(TMP, 'data'); process.env.SERVNIX_FW_DIR = path.join(TMP, 'fw'); });
after(() => { for (const k of ['SERVNIX_DATA_DIR', 'SERVNIX_FW_DIR']) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } fs.rmSync(TMP, { recursive: true, force: true }); });

const preflightStatus = require('../server/lib/fw/preflightStatus');
const fwApply = require('../server/lib/fw/apply');

function det(sockets) {
  return {
    collectedAt: new Date().toISOString(), root: true, sources: { proc: 'ok', processes: 'ok', docker: 'unavailable', systemd: 'ok' },
    sockets: sockets.map((s, i) => ({ family: 4, uid: 0, inode: 10 + i, kernel: false, process: { pid: 5, comm: 'svc' }, address: '0.0.0.0', ...s })),
    docker: { available: false, containers: [], proxies: [] }, systemd: { available: true, units: [] }, wireguard: [],
    mailcow: { detected: false }, sshPorts: [], dashboard: { port: 3000, bind: '127.0.0.1' }, ephemeralRange: [32768, 60999],
  };
}
function svcWith(sockets, calls) {
  return fwApply.create({
    env: process.env, allowlist: () => [], log: () => {}, detect: async () => det(sockets),
    nft: async (args) => { calls.push(args.join(' ')); return args[0] === 'list' ? { ok: false, stderr: 'No such file' } : { ok: true, stdout: '' }; },
  });
}

test('Agent-Snapshot: bereinigt, 0640, ohne Rohdaten; Neustart liest gespeicherte Konfiguration und wendet nie etwas an', async () => {
  const calls = [];
  const sockets = [{ proto: 'udp', port: 51820 }];
  const snap1 = await preflightStatus.collect({ svc: svcWith(sockets, calls) });
  assert.strictEqual(snap1.ok, false);
  assert.strictEqual(snap1.blockers[0].port, 51820);
  assert.ok(snap1.proposal && /^[0-9a-f]{16}$/.test(snap1.proposal.hash));
  const file = preflightStatus.file();
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o640);
  const raw = fs.readFileSync(file, 'utf8');
  assert.doesNotMatch(raw, /"sockets"|"cmdline"|"argv"|"env"/);
  // Nutzer gibt frei (gespeicherte Konfiguration), dann "Neustart": neue Instanzen
  require('../server/lib/fw/config').save({ udpPorts: [51820] });
  const snap2 = await preflightStatus.collect({ svc: svcWith(sockets, calls) });
  assert.strictEqual(snap2.ok, true, 'nach Neustart wird die gespeicherte Freigabe beruecksichtigt');
  assert.ok(!calls.some((c) => c.startsWith('-f') || c.startsWith('-c')), 'Snapshot wendet nie etwas an');
  const read = preflightStatus.read();
  assert.strictEqual(read.ok, true);
  assert.strictEqual(read.stale, false);
});

test('Agent-Job startet, laeuft periodisch und laesst sich stoppen', async () => {
  let n = 0;
  const job = preflightStatus.start({ intervalMs: 20, svc: { preflight: async () => { n++; return { ok: true, blockers: [], warnings: [], endpoints: [], plan: null }; }, files: { pending: path.join(TMP, 'none') } } });
  await new Promise((r) => setTimeout(r, 90));
  job.stop();
  assert.ok(n >= 2, `mehrere Laeufe (${n})`);
});

test('Warteschlange: neue Befehle streng geprueft; Lockdown bleibt nicht delegierbar', () => {
  const q = require('../server/lib/fwCommandQueue');
  assert.deepStrictEqual(q.validate('apply-proposal', 'ace118e17939d53f'), { ok: true, action: 'apply-proposal', args: ['ace118e17939d53f'] });
  assert.strictEqual(q.validate('apply-proposal', '../../x').ok, false);
  assert.strictEqual(q.validate('confirm', 'ACE118E17939D53F').ok, false);
  assert.strictEqual(q.validate('allow-udp-port', '51820').ok, true);
  assert.strictEqual(q.validate('block-udp-port', '0').ok, false);
  assert.strictEqual(q.validate('preflight', 'x').ok, false);
  assert.strictEqual(q.validate('rollback').ok, true);
  assert.strictEqual(q.validate('lockdown').ok, false);
});

test('Agent-Queue: preflight nur lesend; apply-proposal immer mit 120 s Frist', async () => {
  const runs = []; let pre = 0;
  const list = [
    { id: 'a', status: 'pending', action: 'preflight', args: [] },
    { id: 'b', status: 'pending', action: 'apply-proposal', args: ['ace118e17939d53f'] },
  ];
  const fwQueue = {
    expireStale() {}, pending: () => list.filter((c) => c.status === 'pending'),
    claim: (id) => { const c = list.find((x) => x.id === id); c.status = 'running'; return c; },
    complete: (id, r, st) => { list.find((x) => x.id === id).status = st; },
  };
  const runner = require('../server/lib/agentFwQueue').createRunner({
    fwQueue, events: { record() {} }, blocklist: {}, fwScript: '/fw.sh',
    run: async (cmd, args) => { runs.push(args); return { ok: true, stdout: '' }; },
    preflight: async () => { pre++; return { ok: true, blockers: [] }; },
  });
  const done = await runner();
  assert.deepStrictEqual(done.map((d) => d.status), ['success', 'success']);
  assert.deepStrictEqual(runs, [['apply-proposal', 'ace118e17939d53f', '--confirm-within', '120']]);
  assert.strictEqual(pre, 2, 'einmal fuer preflight, einmal nach apply-proposal');
});

/* ---------------------------------------------------------- Dashboard-API */

function fakeDecisions({ admin = true, reauthOk = true } = {}) {
  const calls = { reauth: 0 };
  return {
    calls,
    management: () => ({ allowed: admin }),
    user: () => 'admin',
    guard: (req, res) => { if (!admin) { res.status(403).json({ error: 'admin-required' }); return false; } return true; },
    reauth: (req, res, b) => { calls.reauth++; if (!reauthOk || !b.password) { res.status(401).json({ error: 'reauth-failed' }); return false; } return true; },
  };
}

async function withApp(opts, fn) {
  const app = express(); app.use(express.json());
  const runs = [];
  require('../server/lib/fw/api').mount(app, { decisionsApi: opts.decisions, run: async (a, arg) => { runs.push([a, arg]); return { ok: true, stdout: 'ok' }; } });
  app.post('/lockdown', (req, res) => { if (!require('../server/lib/fw/api').lockdownGate(req, res, { allowlist: ['203.0.113.7'] })) return; res.json({ engaged: true }); });
  const srv = http.createServer(app);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const call = async (method, p, body) => { const r = await fetch(base + p, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json() }; };
  try { await fn(call, runs); } finally { srv.close(); }
}

function writeSnap(extra = {}) {
  preflightStatus.write({
    version: 1, source: 'servnix-agent', generatedAt: new Date().toISOString(), ok: false, active: false,
    blockers: [{ proto: 'udp', port: 51820, message: 'x' }], warnings: [],
    endpoints: [{ proto: 'tcp', port: 443, exposure: 'public', status: 'open', label: 'HTTPS (Website)' }, { proto: 'udp', port: 51820, exposure: 'public', status: 'blocked', label: 'WireGuard' }, { proto: 'tcp', port: 3000, exposure: 'loopback', status: 'local', label: 'Dashboard' }],
    plan: null, proposal: { hash: 'ace118e17939d53f', changes: [], config: {} }, pendingConfirm: null, ...extra,
  });
}

test('API: Lesen ohne Token; Freigabe nur Admin + ausdruecklich + aktueller Hash + Re-Auth', async () => {
  writeSnap({ pendingConfirm: { deadline: '2027-01-01T10:02:00Z', token: '0123456789abcdef' } });
  const dec = fakeDecisions();
  await withApp({ decisions: dec }, async (call, runs) => {
    const g = await call('GET', '/api/v1/firewall/preflight');
    assert.strictEqual(g.status, 200);
    assert.deepStrictEqual(g.body.snapshot.pendingConfirm, { deadline: '2027-01-01T10:02:00Z' });
    assert.doesNotMatch(JSON.stringify(g.body), /0123456789abcdef/);
    assert.strictEqual((await call('POST', '/api/v1/firewall/proposal/apply', { hash: 'ace118e17939d53f', password: 'x' })).body.error, 'explicit-approval-required');
    assert.strictEqual((await call('POST', '/api/v1/firewall/proposal/apply', { hash: 'nope', approve: true, password: 'x' })).body.error, 'invalid-hash');
    assert.strictEqual((await call('POST', '/api/v1/firewall/proposal/apply', { hash: 'ffffffffffffffff', approve: true, password: 'x' })).status, 409);
    assert.strictEqual((await call('POST', '/api/v1/firewall/proposal/apply', { hash: 'ace118e17939d53f', approve: true })).status, 401);
    assert.strictEqual(runs.length, 0, 'ohne Re-Auth kein Auftrag');
    const ok = await call('POST', '/api/v1/firewall/proposal/apply', { hash: 'ace118e17939d53f', approve: true, password: 'richtig' });
    assert.strictEqual(ok.status, 200);
    assert.deepStrictEqual(runs, [['apply-proposal', 'ace118e17939d53f']]);
    // Bestaetigen nutzt das Token serverseitig
    assert.strictEqual((await call('POST', '/api/v1/firewall/confirm')).status, 200);
    assert.deepStrictEqual(runs[1], ['confirm', '0123456789abcdef']);
    assert.strictEqual((await call('POST', '/api/v1/firewall/rollback', {})).status, 401);
    assert.strictEqual((await call('POST', '/api/v1/firewall/rollback', { password: 'richtig' })).status, 200);
  });
});

test('API: Nicht-Admin darf lesen, aber nichts ausloesen', async () => {
  writeSnap();
  await withApp({ decisions: fakeDecisions({ admin: false }) }, async (call, runs) => {
    assert.strictEqual((await call('GET', '/api/v1/firewall/preflight')).status, 200);
    for (const p of ['/api/v1/firewall/preflight/refresh', '/api/v1/firewall/proposal/apply', '/api/v1/firewall/confirm', '/api/v1/firewall/rollback']) {
      assert.strictEqual((await call('POST', p, { approve: true, hash: 'ace118e17939d53f', password: 'x' })).status, 403, p);
    }
    assert.strictEqual(runs.length, 0);
  });
});

test('Lockdown: ohne ausdrueckliche Bestaetigung 428 mit Warnung und betroffenen Diensten', async () => {
  writeSnap();
  await withApp({ decisions: fakeDecisions() }, async (call) => {
    const r = await call('POST', '/lockdown', {});
    assert.strictEqual(r.status, 428);
    assert.match(r.body.warning, /nur die Allowlist/);
    assert.match(r.body.warning, /Website, Mail, DNS/);
    assert.match(r.body.warning, /verspricht nicht/);
    assert.deepStrictEqual(r.body.publicServices.map((s) => s.port), [443, 51820]);
    assert.deepStrictEqual(r.body.allowlist, ['203.0.113.7']);
    assert.strictEqual((await call('POST', '/lockdown', { confirm: true })).status, 428);
    assert.strictEqual((await call('POST', '/lockdown', { confirm: true, acknowledge: 'public-services-unavailable' })).body.engaged, true);
  });
});

test('Kein automatischer Lockdown im Standard (SHIELD_AUTO aus, Modus recommend)', () => {
  const guard = require('../server/guard');
  assert.strictEqual(guard.shieldAutoAllowed({}), false);
  assert.strictEqual(guard.shieldAutoAllowed({ SHIELD_AUTO: 'true' }), false);
  const ex = fs.readFileSync(path.join(__dirname, '..', '.env.example'), 'utf8');
  assert.match(ex, /^SHIELD_AUTO=false$/m);
  assert.match(ex, /^AUTO_UPDATE=false$/m);
  assert.doesNotMatch(ex, /^PROTECTION_MODE=/m);
  assert.strictEqual(require('../server/lib/protectionMode').current({}), 'recommend');
});
