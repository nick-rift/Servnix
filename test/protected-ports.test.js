'use strict';

/** Geschuetzte Ports: Guard (Freigaben) und Port-Schliessen-Vorschau nutzen dieselben Schutzziele. */
const { test } = require('node:test');
const assert = require('node:assert');
const pt = require('../server/lib/protectedTargets');
const pc = require('../server/lib/portClassify');
const safety = require('../server/lib/sentinel/safety');

test('Guard: SSH, Dashboard, 80/443, Mail und DNS sind geschuetzt', () => {
  const env = { SSH_PORT: '2222', DASHBOARD_PORT: '3000' };
  const want = { 22: 'ssh', 2222: 'ssh', 3000: 'dashboard', 80: 'web', 443: 'web', 25: 'mail', 587: 'mail', 993: 'mail', 53: 'dns', 853: 'dns' };
  for (const [port, reason] of Object.entries(want)) {
    const r = pt.checkPort(Number(port), env);
    assert.strictEqual(r.protected, true, `Port ${port}`);
    assert.ok(r.reasons.includes(reason), `Port ${port}: ${r.reasons}`);
  }
  assert.strictEqual(pt.checkPort(8081, env).protected, false);
  for (const p of [53, 853]) assert.ok(safety.protectedPorts(env).includes(p), `protectedPorts enthaelt ${p}`);
  assert.strictEqual(pt.REASON_TEXT.dns, 'DNS-Port (53/853)');
});

test('Port-Schliessen-Vorschau: Website, Mail und DNS blockiert, andere Ports nicht', () => {
  const prev = (port) => pc.closePreview({ port, proto: 'tcp', reachability: 'public', service: 'x' }, { managementPort: 22, dashboardPort: 3000 });
  for (const [port, reason] of [[443, 'web'], [80, 'web'], [25, 'mail'], [53, 'dns'], [22, 'ssh_management'], [3000, 'dashboard']]) {
    const p = prev(port);
    assert.strictEqual(p.protected, true, `Port ${port}`);
    assert.ok(p.protectedReasons.includes(reason), `Port ${port}: ${p.protectedReasons}`);
  }
  assert.strictEqual(prev(6667).protected, false);
});
