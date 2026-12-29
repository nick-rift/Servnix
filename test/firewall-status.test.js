'use strict';

const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const status = require('../server/lib/firewallStatus');
const firewall = require('../server/lib/firewall');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-firewall-status-'));
const file = path.join(tmp, 'firewall-status.json');

after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test('Firewall-Agent-Snapshot enthaelt nur erlaubte Betriebsdaten', () => {
  const out = status.sanitizeSnapshot({
    servnix: { active: true, defaultDeny: true, rateLimiting: true, raw: 'secret-like nft dump' },
    fail2ban: { available: true, running: true, jails: ['sshd'], raw: 'private raw output' },
    ddos: { synCookiesOn: true, rpFilterOn: true, redirectsOff: true, params: { 'net.ipv4.tcp_syncookies': '1', secret: 'drop' } },
    ports: { available: true, ports: [{ proto: 'tcp', host: '0.0.0.0', port: 443, cgroup: 'private-cgroup' }] },
  });
  assert.equal(out.source, 'servnix-agent');
  assert.equal(out.servnix.raw, undefined);
  assert.equal(out.fail2ban.raw, undefined);
  assert.equal(out.ddos.params.secret, undefined);
  assert.equal(out.ports.ports[0].cgroup, undefined);
});

test('Snapshot wird atomar geschrieben, frisch gelesen und stale verworfen', () => {
  status.write({
    servnix: { active: true, defaultDeny: true, rateLimiting: true, statefulFiltering: true, ruleCount: 12 },
    ddos: { synCookiesOn: true, rpFilterOn: true, redirectsOff: true },
  }, { file });
  const fresh = status.readFresh({ file });
  assert.equal(fresh.source, 'servnix-agent');
  assert.equal(fresh.servnix.active, true);
  assert.equal(typeof fresh.ageSeconds, 'number');
  assert.equal(status.readFresh({ file, now: Date.now() + 121_000 }), null);
  assert.equal(fs.statSync(file).mode & 0o777, 0o640);
});

test('Dashboard uebernimmt frischen Agent-Nachweis statt unpruefbarem lokalen Firewall-Status', () => {
  const merged = firewall.mergeAgentSnapshot(
    {
      servnix: { active: null, permissionDenied: true },
      ufw: { available: false },
      fail2ban: { available: true, running: null, permissionDenied: true },
      ddos: { synCookiesOn: null, rpFilterOn: null, redirectsOff: null },
      ports: { available: true, privileged: false },
      permissionDenied: true,
    },
    {
      source: 'servnix-agent',
      ageSeconds: 4,
      servnix: { active: true, defaultDeny: true, rateLimiting: true },
      fail2ban: { available: true, running: true, jails: ['sshd'] },
      ddos: { synCookiesOn: true, rpFilterOn: true, redirectsOff: true },
    },
  );
  assert.equal(merged.servnix.active, true);
  assert.equal(merged.servnix.via, 'agent-status');
  assert.equal(merged.fail2ban.running, true);
  assert.equal(merged.permissionDenied, false);
  assert.equal(merged.firewallStatusSource, 'servnix-agent');
});

