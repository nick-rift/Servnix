'use strict';

const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-fw-internal-'));
const old = { ...process.env };
process.env.SERVNIX_DATA_DIR = path.join(tmp, 'data');
process.env.SERVNIX_FW_DIR = path.join(tmp, 'fw');
const fwConfig = require('../server/lib/fw/config');
const fwApply = require('../server/lib/fw/apply');
const queue = require('../server/lib/fwCommandQueue');

after(() => {
  for (const k of ['SERVNIX_DATA_DIR', 'SERVNIX_FW_DIR']) {
    if (old[k] === undefined) delete process.env[k]; else process.env[k] = old[k];
  }
  fs.rmSync(tmp, { recursive: true, force: true });
});

function detection() {
  return {
    collectedAt: new Date().toISOString(), root: true, sources: { proc: 'ok', processes: 'ok', docker: 'unavailable', systemd: 'ok' },
    sockets: [], docker: { available: false, containers: [], proxies: [] }, systemd: { available: true, units: [] }, wireguard: [],
    mailcow: { detected: false }, sshPorts: [], dashboard: { port: 3000, bind: '127.0.0.1' }, ephemeralRange: [32768, 60999],
  };
}

function service() {
  return fwApply.create({
    env: process.env, fs, detect: async () => detection(), allowlist: () => [], log: () => {},
    nft: async (args) => args[0] === 'list' ? { ok: false, stderr: 'No such file' } : { ok: true, stdout: '' },
  });
}

test('Interne Firewall-Regel: wird normalisiert gespeichert und macht den Port nicht öffentlich', async () => {
  const svc = service();
  const add = await svc.changeInternal('add', 'tcp', 3306, ['192.168.10.0/24']);
  assert.equal(add.ok, true);
  assert.equal(add.savedOnly, true);
  const cfg = fwConfig.load().config;
  assert.equal(cfg.internal.length, 1);
  assert.deepEqual({ proto: cfg.internal[0].proto, port: cfg.internal[0].port, from: cfg.internal[0].from }, { proto: 'tcp', port: 3306, from: ['192.168.10.0/24'] });
  assert.equal(cfg.tcpPorts.includes(3306), false);

  const remove = await svc.changeInternal('remove', 'tcp', 3306, ['192.168.10.0/24']);
  assert.equal(remove.ok, true);
  assert.deepEqual(fwConfig.load().config.internal, []);
});

test('Interne Queue-Kommandos: CIDR und Protokoll werden beim Einstellen und Claim erneut geprüft', () => {
  const valid = queue.validate('allow-internal', ['udp', '51820', '10.8.0.0/24']);
  assert.deepEqual(valid, { ok: true, action: 'allow-internal', args: ['udp', '51820', '10.8.0.0/24'] });
  assert.equal(queue.validate('allow-internal', ['tcp', '3306', '0.0.0.0/0']).ok, false);
  assert.equal(queue.validate('allow-internal', ['tcp', '3306', '8.8.8.8/8']).ok, false);
  assert.equal(queue.validate('allow-internal', ['tcp', '3306', 'not-a-network']).ok, false);
  assert.equal(queue.validate('block-internal', ['icmp', '3306', '10.0.0.0/8']).ok, false);
});

test('Root-Agent reicht interne Regeln als feste Argumente an das Firewall-Script weiter', async () => {
  const rows = [{ id: 'internal-1', status: 'pending', action: 'allow-internal', args: ['tcp', '3306', '10.8.0.0/24'] }];
  const runs = [];
  const runner = require('../server/lib/agentFwQueue').createRunner({
    fwQueue: {
      expireStale() {}, pending: () => rows.filter((x) => x.status === 'pending'),
      claim: () => { rows[0].status = 'running'; return rows[0]; },
      complete: (id, r, status) => { rows[0].status = status; },
    },
    blocklist: {}, events: { record() {} }, fwScript: '/servnix-firewall.sh',
    run: async (cmd, args) => { runs.push([cmd, args]); return { ok: true, stdout: '' }; },
    preflight: async () => ({ ok: true, blockers: [] }),
  });
  const done = await runner();
  assert.deepEqual(done.map((x) => x.status), ['success']);
  assert.deepEqual(runs[0], ['/servnix-firewall.sh', ['allow-internal', 'tcp', '3306', '10.8.0.0/24']]);
});

test('Root-Agent aktiviert den Honeypot zusammen mit seiner oeffentlichen TCP-Regel und raeumt sie wieder auf', async () => {
  const rows = [
    { id: 'hp-on', status: 'pending', action: 'honeypot-enable', args: ['2222'] },
    { id: 'hp-off', status: 'pending', action: 'honeypot-disable', args: [] },
  ];
  const runs = [];
  let preflightRuns = 0;
  const settings = { isLocked: () => false, update: (patch) => ({ ok: true, patch }) };
  let state = { enabled: false, port: 2222 };
  const honeypot = {
    enable: async (port) => { state = { enabled: true, port }; return { ok: true, port }; },
    disable: async () => { state = { ...state, enabled: false }; return { ok: true }; },
    getState: () => state,
  };
  const runner = require('../server/lib/agentFwQueue').createRunner({
    fwQueue: {
      expireStale() {}, pending: () => rows.filter((x) => x.status === 'pending'),
      claim: (id) => { const c = rows.find((x) => x.id === id); c.status = 'running'; return c; },
      complete: (id, r, status) => { rows.find((x) => x.id === id).status = status; },
    },
    blocklist: {}, events: { record() {} }, settings, honeypot, fwScript: '/servnix-firewall.sh',
    run: async (cmd, args) => { runs.push([cmd, args]); return { ok: true, stdout: 'ok' }; },
    preflight: async () => { preflightRuns++; return { ok: true, blockers: [] }; },
  });
  const done = await runner();
  assert.deepEqual(done.map((x) => x.status), ['success', 'success']);
  assert.deepEqual(runs, [
    ['/servnix-firewall.sh', ['allow-port', '2222']],
    ['/servnix-firewall.sh', ['block-port', '2222']],
  ]);
  assert.equal(preflightRuns, 2);
  assert.equal(state.enabled, false);
});
