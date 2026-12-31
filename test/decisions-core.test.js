'use strict';

/**
 * Etappe 4 – Freigabe-Workflow, Kernlogik mit injizierten Abhaengigkeiten
 * (keine Firewall, kein Server): Freigabefenster, TTL-Grenzen, nicht
 * angebotene Aktionsarten, Doppel-Freigabe, Copilot-/Provider-Ausfall,
 * Erreichbarkeits-Vergleich, geschuetzte Ziele, Backup-Pflicht und
 * Isolation von Sentinel/Copilot.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test } = require('node:test');
const assert = require('node:assert');

process.env.SERVNIX_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-decisions-core-'));
const decisions = require('../server/lib/decisions');
const reachability = require('../server/lib/reachability');
const protectedTargets = require('../server/lib/protectedTargets');

const ROOT = path.join(__dirname, '..');
const EV_PREFIX = /^(decision|kind|target|user|source|guard|actionId|expiresAt|agent|reason|error)=/;

function harness({ copilotThrows = false, copilot = null, recommendation = { type: 'block_ip', target: '203.0.113.5', suggestedTtlSeconds: 7200 }, applyDelayMs = 0, applyResult = null } = {}) {
  let t = Date.parse('2026-12-31T12:00:00Z');
  const store = new Map(); const calls = []; const audits = []; const actionsDb = new Map();
  const db = {
    saveDecision: (d) => store.set(d.decisionId, JSON.parse(JSON.stringify(d))),
    getDecision: (id) => (store.has(id) ? JSON.parse(JSON.stringify(store.get(id))) : null),
    listDecisions: () => [...store.values()],
    sentinelGetIncident: (id) => (id === 'inc-1' ? { incidentId: 'inc-1', status: 'open', severity: 'high', affectedService: 'ssh', recommendation } : null),
    latestCopilotAnalysis: () => { if (copilotThrows) throw new Error('provider down'); return copilot; },
    getAction: (id) => actionsDb.get(id) || null,
  };
  const actions = {
    preview: async (kind, p) => ({ ok: true, preview: { kind, target: p.ip }, guard: p.ip === '198.51.100.1' ? { ok: false, reason: 'allowlist', codes: ['allowlist'] } : { ok: true } }),
    apply: async (kind, p, o) => {
      calls.push({ kind, p, o });
      if (applyDelayMs) await new Promise((r) => setTimeout(r, applyDelayMs));
      if (o.onBackup) await o.onBackup({ ip: p.ip, wasBlocked: false });
      const r = applyResult || { ok: true, actionId: o.actionId, expiresAt: new Date(t + o.ttlSeconds * 1000).toISOString(), healthchecks: [{ ok: true, check: 'admin-ip' }] };
      actionsDb.set(o.actionId, { actionId: o.actionId, rolledBack: false, expiresAt: r.expiresAt });
      return r;
    },
    rollback: async (id) => { const a = actionsDb.get(id); a.rolledBack = true; return { ok: true }; },
  };
  const blocklist = { normalizeIp: (x) => String(x || '').trim(), listBlocked: () => ({}), isBlocked: () => false };
  const svc = decisions.create({
    db: () => db, actions, blocklist, audit: (e) => audits.push(e), now: () => t,
    reachability: { snapshot: async () => ({}), compare: () => ({ ok: true, regressions: [], unchecked: [] }) },
    fwQueue: { get: () => null }, env: {}, isRoot: () => false,
  });
  return { svc, calls, audits, store, actionsDb, advance: (ms) => { t += ms; }, now: () => t };
}

test('Freigabefenster: nach 10 Minuten ist die Vorschau abgelaufen -> keine Ausfuehrung', async () => {
  const h = harness();
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' });
  h.advance(decisions.APPROVAL_WINDOW_MS + 1);
  assert.strictEqual(h.svc.get(d.decisionId).status, 'preview-expired');
  await assert.rejects(h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash }), { code: 'preview-expired' });
  assert.strictEqual(h.calls.length, 0);
});

test('TTL: Standard 1 h, nur 5 min bis 24 h, Ablauf wird an die Aktion weitergegeben', async () => {
  const h = harness();
  assert.strictEqual((await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' })).ttlSeconds, 3600);
  for (const bad of [0, 60, 299, 86401, 'abc', -5, 1.5]) {
    await assert.rejects(h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, ttlSeconds: bad, requestedBy: 'admin' }), { code: 'invalid-ttl' }, String(bad));
  }
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, ttlSeconds: 900, requestedBy: 'admin' });
  const a = await h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash });
  assert.strictEqual(h.calls[0].o.ttlSeconds, 900);
  assert.strictEqual(h.calls[0].o.requireBackup, true, 'Backup ist Pflicht');
  assert.strictEqual(h.calls[0].o.manual, true);
  assert.strictEqual(a.status, 'applied');
  h.advance(901 * 1000);
  assert.strictEqual(h.svc.get(d.decisionId).expiryPending, true, 'faellig - der Agent nimmt zurueck');
  h.actionsDb.get(a.actionId).rolledBack = true;
  assert.strictEqual(h.svc.get(d.decisionId).status, 'expired');
});

test('Nicht angebotene Aktionsarten, unbekannte Parameter, ungueltige IP', async () => {
  const h = harness();
  for (const kind of Object.keys(decisions.NOT_OFFERED)) {
    await assert.rejects(h.svc.propose({ kind, params: {}, requestedBy: 'admin' }), { code: 'kind-not-allowed' }, kind);
  }
  assert.ok(decisions.NOT_OFFERED.emergency_lockdown);
  await assert.rejects(h.svc.propose({ kind: 'rm_rf', params: {}, requestedBy: 'admin' }), { code: 'unknown-kind' });
  await assert.rejects(h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5', port: 22 }, requestedBy: 'admin' }), { code: 'unknown-param' });
  await assert.rejects(h.svc.propose({ kind: 'block_ip', params: { ip: 'not-an-ip' }, requestedBy: 'admin' }), { code: 'invalid-ip' });
  await assert.rejects(h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' } }), { code: 'invalid-user' });
  assert.strictEqual(h.calls.length, 0);
});

test('Gesperrte Vorschau (Guard) ist nicht freigebbar', async () => {
  const h = harness();
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '198.51.100.1' }, requestedBy: 'admin' });
  assert.strictEqual(d.status, 'blocked'); assert.strictEqual(d.approvable, false);
  await assert.rejects(h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash }), { code: 'not-approvable' });
  assert.strictEqual(h.calls.length, 0);
});

test('Gleichzeitige Doppel-Freigabe fuehrt genau einmal aus', async () => {
  const h = harness({ applyDelayMs: 50 });
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' });
  const r = await Promise.allSettled([h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash }), h.svc.approve(d.decisionId, { user: 'admin2', confirmHash: d.previewHash })]);
  assert.strictEqual(r.filter((x) => x.status === 'fulfilled').length, 1);
  assert.strictEqual(r.find((x) => x.status === 'rejected').reason.code, 'not-approvable');
  assert.strictEqual(h.calls.length, 1);
});

test('Fehlgeschlagener Healthcheck -> Status rolledback; Backup-Fehler -> failed', async () => {
  const h = harness({ applyResult: { ok: false, actionId: 'x', healthcheckFailed: true, rolledBack: true, reason: 'nicht mehr erreichbar: website', healthchecks: [{ ok: false, check: 'reachability', reason: 'website' }] } });
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' });
  const a = await h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash });
  assert.strictEqual(a.status, 'rolledback'); assert.match(a.rollbackReason, /website/);
  assert.ok(h.audits.some((e) => e.type === 'decision-auto-rollback'));
  const h2 = harness({ applyResult: { ok: false, backupFailed: true, error: 'Backup fehlgeschlagen' } });
  const d2 = await h2.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' });
  const a2 = await h2.svc.approve(d2.decisionId, { user: 'admin', confirmHash: d2.previewHash });
  assert.strictEqual(a2.status, 'failed'); assert.strictEqual(a2.error, 'backup-failed');
});

test('Copilot-/Provider-Ausfall: Vorschlag kommt aus der Regel, Copilot ist nur Hinweis', async () => {
  const down = harness({ copilotThrows: true });
  const s = down.svc.suggestions('inc-1');
  assert.deepStrictEqual(s.copilot, { available: false, reason: 'copilot-unavailable' });
  assert.deepStrictEqual(s.proposal, { kind: 'block_ip', params: { ip: '203.0.113.5' }, ttlSeconds: 7200, source: 'sentinel', analysisId: null });
  // Regel sagt "beobachten", Copilot "sperren": kein Vorschlag (Copilot verstaerkt nie)
  const weak = harness({ recommendation: { type: 'observe', target: null }, copilot: { analysisId: 'a1', status: 'ok', at: 'x', result: { recommendedNextStep: { type: 'block_ip', target: '203.0.113.5' }, confidence: 0.9 } } });
  const s2 = weak.svc.suggestions('inc-1');
  assert.strictEqual(s2.copilot.available, true); assert.strictEqual(s2.proposal, null); assert.strictEqual(s2.auto, false);
  assert.throws(() => down.svc.suggestions('nope'), { code: 'incident-not-found' });
  assert.strictEqual(down.calls.length + weak.calls.length, 0);
  assert.strictEqual(down.store.size + weak.store.size, 0, 'Vorschlaege legen nichts an');
});

test('Audit: nur Entscheidungs-ID, Art, Ziel, Benutzer und Ergebnis - nie Passwort/MFA/Freitext-Secrets', async () => {
  const h = harness();
  const d = await h.svc.propose({ kind: 'block_ip', params: { ip: '203.0.113.5' }, requestedBy: 'admin' });
  await h.svc.approve(d.decisionId, { user: 'admin', confirmHash: d.previewHash, reason: 'Key ' + ['sk-proj', 'TEST', 'NOT', 'A', 'REAL', 'KEY', 'DECISION'].join('-') + ' password=hunter2hunter2' });
  for (const e of h.audits) for (const x of e.evidence) assert.match(x, EV_PREFIX, x);
  const stored = JSON.stringify([...h.store.values()]);
  assert.ok(!stored.includes('NOT-A-REAL-KEY-DECISION'), 'Secret im Freitext wird geschwaerzt');
  const aud = JSON.stringify(h.audits);
  assert.ok(!aud.includes('hunter2hunter2') && !aud.includes('NOT-A-REAL-KEY-DECISION'), 'Begruendungstext landet nie im Audit');
});

test('Erreichbarkeit: nur ein vorher erreichbarer Dienst, der danach fehlt, ist eine Regression', () => {
  const ok = { status: 'ok' }; const down = { status: 'down' };
  const before = { website: ok, dashboard: ok, ssh: ok, mail: { 25: ok, 587: down } };
  assert.deepStrictEqual(reachability.compare(before, { website: ok, dashboard: ok, ssh: ok, mail: { 25: ok, 587: down } }).regressions, []);
  assert.deepStrictEqual(reachability.compare(before, { website: down, dashboard: ok, ssh: down, mail: { 25: down, 587: down } }).regressions, ['website', 'ssh', 'mail:25']);
  const nc = reachability.compare({ website: { status: 'not_configured' }, dashboard: ok, ssh: down, mail: {} }, { website: { status: 'not_configured' }, dashboard: ok, ssh: down, mail: {} });
  assert.strictEqual(nc.ok, true); assert.deepStrictEqual(nc.unchecked, ['website:not_configured', 'ssh:down']);
  const t = reachability.targets({ AVAILABILITY_URL: 'https://example.net/', PORT: '3100', SSH_PORT: '2222' });
  assert.deepStrictEqual([t.website, t.dashboard, t.sshPort], ['https://example.net/', 'http://127.0.0.1:3100/api/health', 2222]);
  assert.deepStrictEqual(t.mailPorts, [25, 110, 143, 465, 587, 993, 995, 4190]);
  assert.strictEqual(reachability.targets({}).website, null, 'ohne URL: not_configured, kein falsches ok');
});

test('Geschuetzte Ziele: Allowlist, Admin, LAN/Loopback/Sonderadressen, Trusted Proxy, Server-IP; Ports SSH/Dashboard/Web/Mail', () => {
  const ctx = (extra = {}) => ({ env: { TRUSTED_PROXIES: '203.0.113.200', ...extra.env }, isAllowlisted: (ip) => ip === '198.51.100.1', selfIps: ['203.0.113.250'], adminIps: ['203.0.113.9'], ...extra });
  const codes = (ip) => protectedTargets.checkIp(ip, ctx()).reasons;
  assert.deepStrictEqual(codes('203.0.113.5'), []);
  assert.ok(codes('198.51.100.1').includes('allowlist'));
  assert.ok(codes('203.0.113.9').includes('admin-ip'));
  assert.ok(codes('203.0.113.200').includes('trusted-proxy'));
  assert.ok(codes('203.0.113.250').includes('server-ip'));
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.0.2', '169.254.1.1', '100.64.0.1', '224.0.0.1', '0.0.0.0', '255.255.255.255', '::1', 'fd12::1', 'fe80::1', 'ff02::1']) {
    assert.ok(codes(ip).includes('private-lan-loopback'), ip);
  }
  assert.deepStrictEqual(protectedTargets.checkIp('kaputt', ctx()).reasons, ['invalid-ip']);
  const env = { SSH_PORT: '2222', PORT: '3100' };
  for (const [p, r] of [[22, 'ssh'], [2222, 'ssh'], [3100, 'dashboard'], [80, 'web'], [443, 'web'], [25, 'mail'], [465, 'mail'], [587, 'mail'], [993, 'mail'], [995, 'mail'], [143, 'mail'], [110, 'mail'], [4190, 'mail']]) {
    assert.ok(protectedTargets.checkPort(p, env).reasons.includes(r), `${p}`);
  }
  assert.strictEqual(protectedTargets.checkPort(8081, env).protected, false);
  assert.strictEqual(protectedTargets.checkPort(0, env).protected, true);
});

test('actions.apply mit Backup-Pflicht: schlaegt das Backup fehl, wird NICHTS ausgefuehrt', async () => {
  const actions = require('../server/lib/actions');
  const def = actions.KINDS.block_ip;
  const orig = { snapshot: def.snapshot, run: def.run };
  let ran = false;
  def.snapshot = () => { throw new Error('Datenordner nicht beschreibbar'); };
  def.run = async () => { ran = true; return { ok: true }; };
  try {
    const r = await actions.apply('block_ip', { ip: '203.0.113.77' }, { manual: true, requireBackup: true, ttlSeconds: 600, source: 'decision' });
    assert.strictEqual(r.ok, false); assert.strictEqual(r.backupFailed, true);
    assert.strictEqual(ran, false, 'keine Aenderung ohne Backup');
  } finally { Object.assign(def, orig); }
  // Undo respektiert eine schon vorher bestehende Sperre
  const u = await def.undo({ ip: '203.0.113.78', wasBlocked: true });
  assert.strictEqual(u.ok, true); assert.match(u.detail, /bereits gesperrt/);
  // Guard laeuft auch vor Helper-Aktionen: geschuetzte Ports werden abgewiesen
  const cp = await actions.apply('close_port', { port: 443 }, { manual: true });
  assert.strictEqual(cp.blocked, true);
  assert.strictEqual((await actions.preview('close_port', { port: 22 })).guard.ok, false);
});

test('Sentinel und Copilot koennen keine Aktion ausfuehren; Freigabe-Module rufen keine Shell/sudo auf', () => {
  const FORBIDDEN = /require\(['"`](?:\.\.?\/)+(?:actions|decisions|decisionsApi|blocklist|fwCommandQueue|shield|firewall|firewallStatus|privilegedHelper|availabilityActions)['"`]\)/;
  const offenders = [];
  for (const dir of ['sentinel', 'ai']) {
    for (const f of fs.readdirSync(path.join(ROOT, 'server', 'lib', dir))) {
      const src = fs.readFileSync(path.join(ROOT, 'server', 'lib', dir, f), 'utf8');
      if (FORBIDDEN.test(src)) offenders.push(`${dir}/${f}`);
    }
  }
  assert.deepStrictEqual(offenders, []);
  // Der Sentinel-Collector liest nur: journalctl, dmesg, systemctl list-units
  const src = fs.readFileSync(path.join(ROOT, 'server', 'lib', 'sentinel', 'sources.js'), 'utf8');
  const cmds = [...src.matchAll(/\brun\('([^']+)',\s*\[([^\]]*)/g)].map((m) => `${m[1]} ${m[2].split(',')[0].replace(/'/g, '').trim()}`);
  assert.deepStrictEqual(cmds.sort(), ['dmesg -T', 'journalctl -q', 'systemctl list-units']);
  for (const dir of ['sentinel', 'ai']) for (const f of fs.readdirSync(path.join(ROOT, 'server', 'lib', dir))) {
    if (dir === 'sentinel' && f === 'sources.js') continue;
    assert.ok(!/require\(['"`]\.\.\/exec['"`]\)|child_process/.test(fs.readFileSync(path.join(ROOT, 'server', 'lib', dir, f), 'utf8')), `${dir}/${f} startet Prozesse`);
  }
  for (const f of ['decisions.js', 'decisionsApi.js', 'reachability.js', 'protectedTargets.js']) {
    const src = fs.readFileSync(path.join(ROOT, 'server', 'lib', f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.ok(!/child_process|\bsudo\b|execFile|spawn\(|require\(['"]\.\/exec['"]\)/.test(src), `${f} enthaelt Shell-/sudo-Aufrufe`);
  }
  // Der einzige Aufrufer von approve() ist die HTTP-Route (Admin-Klick)
  const callers = [];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p); } else if (p.endsWith('.js') && /\.approve\(/.test(fs.readFileSync(p, 'utf8'))) callers.push(path.relative(ROOT, p)); } };
  walk(path.join(ROOT, 'server'));
  assert.deepStrictEqual(callers, ['server/lib/decisionsApi.js']);
});

test('Agent bleibt nach Aktionsfehlern aktiv: Ausnahme und ok:false markieren nur den Auftrag als failed', async () => {
  const fwQueue = require('../server/lib/fwCommandQueue');
  const ids = ['203.0.113.101', '203.0.113.102', '203.0.113.103'].map((ip) => fwQueue.enqueue('block-ip', ip).id);
  const seen = [];
  const runOnce = require('../server/lib/agentFwQueue').createRunner({
    fwQueue, events: { record: () => { throw new Error('Audit kaputt'); } },
    blocklist: {
      applyQueuedFirewallAction: async (action, ip) => { seen.push(ip); if (ip.endsWith('101')) throw new Error('nft nicht da'); return ip.endsWith('102') ? { ok: false, error: 'abgelehnt' } : { ok: true }; },
      finalizeQueuedUnblock: () => {},
    },
    run: async () => { throw new Error('darf nicht aufgerufen werden'); },
  });
  const r = await runOnce();
  assert.deepStrictEqual(seen, ['203.0.113.101', '203.0.113.102', '203.0.113.103'], 'alle Auftraege bearbeitet');
  assert.deepStrictEqual(ids.map((id) => fwQueue.get(id).status), ['failed', 'failed', 'success']);
  assert.deepStrictEqual(r.map((x) => x.status), ['failed', 'failed', 'success']);
  assert.deepStrictEqual(await runOnce(), [], 'naechster Durchlauf laeuft normal weiter');
  // Ablauf-Sweep: ein Rollback mit Ausnahme blockiert die uebrigen nicht und wirft nicht
  const actions = require('../server/lib/actions');
  const dbm = require('../server/lib/db').get();
  const past = new Date(Date.now() - 1000).toISOString();
  const rec = (id, kind, backup) => dbm.recordAction({ actionId: id, timestamp: past, kind, target: id, mode: 'safe_auto', dryRun: false, applied: true, rolledBack: false, backup, expiresAt: past, detail: 'test' });
  rec('sweep-a', 'unknown_kind', {});                                 // ok:false
  rec('sweep-c', 'block_ip', { ip: '203.0.113.113' });                // undo wirft
  rec('sweep-b', 'tighten_ratelimit', { RATE_LIMIT_MAX_REQUESTS: '120' });
  const orig = actions.KINDS.block_ip.undo;
  actions.KINDS.block_ip.undo = async () => { throw new Error('Rollback kaputt'); };
  let sw;
  try { sw = await actions.sweepExpired(); } finally { actions.KINDS.block_ip.undo = orig; }
  assert.ok(sw.failed.includes('sweep-a') && sw.failed.includes('sweep-c'), JSON.stringify(sw));
  assert.ok(sw.actionIds.includes('sweep-b'), 'uebrige Ablaeufe werden trotzdem zurueckgenommen');
});
