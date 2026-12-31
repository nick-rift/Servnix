'use strict';

/**
 * Agent-Zustaende (aktiv, gestoppt, Heartbeat veraltet, nicht installiert, nicht erreichbar,
 * unbekannt). Nur "aktiv" darf zu einem gruenen Gesamtstatus fuehren. Der End-to-End-Teil
 * startet den ECHTEN Agenten (server/agent.js) – abgeschottet in einem eigenen
 * Netzwerk-Namespace, damit nftables des Hosts unberuehrt bleiben.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const hb = require('../server/lib/guardHeartbeat');
const st = require('../server/lib/agentStatus');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-agentstate-'));
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGKILL'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });

const write = (name, obj) => { const f = path.join(TMP, name); fs.writeFileSync(f, typeof obj === 'string' ? obj : JSON.stringify(obj)); return f; };
const NOW = Date.parse('2026-12-31T12:00:00Z');
const iso = (secAgo) => new Date(NOW - secAgo * 1000).toISOString();

test('Heartbeat: Gruende ok, stale, stopped, missing, unreadable, invalid', () => {
  assert.strictEqual(hb.read(write('ok.json', { at: iso(10), pid: 1, intervalSeconds: 30 }), NOW).reason, 'ok');
  const stale = hb.read(write('stale.json', { at: iso(200), pid: 1, intervalSeconds: 30 }), NOW);
  assert.deepStrictEqual([stale.alive, stale.reason, stale.ageSec], [false, 'stale', 200]);
  const stopped = hb.read(write('stopped.json', { at: iso(5), pid: 1, intervalSeconds: 30, stopped: true }), NOW);
  assert.deepStrictEqual([stopped.alive, stopped.reason], [false, 'stopped']);
  assert.strictEqual(hb.read(path.join(TMP, 'gibt-es-nicht.json'), NOW).reason, 'missing');
  fs.mkdirSync(path.join(TMP, 'dir.json')); // Lesen schlaegt fehl, aber nicht mit ENOENT
  assert.strictEqual(hb.read(path.join(TMP, 'dir.json'), NOW).reason, 'unreadable');
  assert.strictEqual(hb.read(write('bad.json', '{kaputt'), NOW).reason, 'invalid');
  assert.strictEqual(hb.read(write('nodate.json', { at: 'gestern' }), NOW).reason, 'invalid');
  assert.strictEqual(hb.read(write('future.json', { at: iso(-3600), intervalSeconds: 30 }), NOW).reason, 'invalid', 'Zeit in der Zukunft ist nicht "lebendig"');
});

test('Agent-Zustand: Zuordnung und nie gruen ohne lebenden Agenten', () => {
  const cases = [
    [{ alive: true, reason: 'ok' }, undefined, 'active'],
    [{ alive: false, reason: 'stopped' }, true, 'down'],
    [{ alive: false, reason: 'stale', ageSec: 120, intervalSeconds: 30 }, true, 'heartbeat_stale'],
    [{ alive: false, reason: 'stale', ageSec: 3600, intervalSeconds: 30 }, true, 'down'],
    [{ alive: false, reason: 'missing' }, false, 'not_installed'],
    [{ alive: false, reason: 'missing' }, true, 'down'],
    [{ alive: false, reason: 'unreadable' }, true, 'unreachable'],
    [{ alive: false, reason: 'invalid' }, true, 'unknown'],
    [{ alive: false }, undefined, 'down'],
  ];
  for (const [h, installed, want] of cases) {
    assert.strictEqual(st.agentStateOf(h, installed), want, JSON.stringify(h));
    const r = st.compute({ heartbeat: h, agentInstalled: installed, incidents: [], protection: { level: 'strong' } });
    assert.strictEqual(r.agentState, want);
    if (want !== 'active') {
      assert.notStrictEqual(r.color, 'green', `${want} darf nie gruen sein`);
      assert.strictEqual(r.status, st.AGENT_STATUS[want]);
    }
  }
  assert.strictEqual(st.compute({ heartbeat: { alive: true, reason: 'ok' }, incidents: [], protection: { level: 'strong' } }).color, 'green');
});

test('markStopped ueberschreibt nur den eigenen Heartbeat', () => {
  const own = write('own.json', { at: iso(1), pid: process.pid, intervalSeconds: 30 });
  assert.strictEqual(hb.markStopped(own), true);
  assert.strictEqual(hb.read(own).reason, 'stopped');
  const foreign = write('foreign.json', { at: iso(1), pid: process.pid + 99999, intervalSeconds: 30 });
  assert.strictEqual(hb.markStopped(foreign), false);
  assert.strictEqual(JSON.parse(fs.readFileSync(foreign, 'utf8')).stopped, undefined);
});

function hasUnshare() { try { execFileSync('unshare', ['--net', 'true'], { stdio: 'ignore' }); return true; } catch { return false; } }
const UNIT_PRESENT = ['/etc/systemd/system/servnix-agent.service', '/lib/systemd/system/servnix-agent.service', '/usr/lib/systemd/system/servnix-agent.service'].some((f) => fs.existsSync(f));
const e2eSkip = process.getuid && process.getuid() !== 0 ? 'braucht root (echter Agent)' : (!hasUnshare() ? 'unshare --net nicht verfuegbar' : false);

test('E2E: echter Agent – nicht installiert -> aktiv -> gestoppt', { skip: e2eSkip, timeout: 120000 }, async () => {
  const data = path.join(TMP, 'data'); fs.mkdirSync(data, { mode: 0o700 });
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(AI_|SERVNIX_|GUARD_|AVAILABILITY_|SCAN_TARGET|DASHBOARD_|SENTINEL_)/.test(k))),
    SERVNIX_DATA_DIR: data, SERVNIX_ENV_FILES: path.join(TMP, 'none.env'),
    SERVNIX_AGENT_SECRETS_DIR: path.join(TMP, 'secrets'), SERVNIX_QUARANTINE_DIR: path.join(TMP, 'quarantine'),
    PROTECTION_MODE: 'recommend', SERVNIX_UPDATE_CHECK: 'false', SENTINEL_ENABLED: 'false', GEO_LOOKUP: 'false',
    SERVER_PUBLIC_IP: '203.0.113.5', SHIELD_AUTO: 'false', USB_LOCKDOWN: 'false',
  };
  const port = 33100 + (process.pid % 50);
  const base = `http://127.0.0.1:${port}`;
  const dash = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore', env: { ...env, PORT: String(port), HOST: '127.0.0.1', AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '' } });
  procs.push(dash);
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const status = async () => (await fetch(`${base}/api/v1/agent/status`)).json();

  const before = await status();
  assert.strictEqual(before.agentRunning, false);
  if (!UNIT_PRESENT) assert.deepStrictEqual([before.agentState, before.status], ['not_installed', 'agent_not_installed']);

  const agent = spawn('unshare', ['--net', '--', process.execPath, '--no-warnings', 'server/agent.js'], { cwd: ROOT, stdio: 'ignore', env });
  procs.push(agent);
  let s = null;
  for (let i = 0; i < 60; i++) { s = await status(); if (s.agentState === 'active') break; await new Promise((r) => setTimeout(r, 500)); }
  assert.strictEqual(s.agentState, 'active', 'echter Agent meldet sich per Heartbeat');
  assert.strictEqual(s.agentRunning, true);
  assert.ok(s.lastHeartbeat);

  const exited = new Promise((r) => agent.once('exit', r));
  agent.kill('SIGTERM'); // unshare reicht das Signal an den Agenten weiter
  await exited;
  for (let i = 0; i < 20; i++) { s = await status(); if (s.agentState === 'down') break; await new Promise((r) => setTimeout(r, 250)); }
  assert.deepStrictEqual([s.agentState, s.status, s.agentRunning], ['down', 'agent_down', false]);
  assert.strictEqual(s.heartbeatReason, 'stopped');
  assert.ok(s.lastHeartbeat, 'letzter Heartbeat bleibt sichtbar');
});
