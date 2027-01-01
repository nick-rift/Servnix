'use strict';
// Release-Pruefung: SSH bleibt in der Servnix-Firewall immer erreichbar (eigene Regel vor den
// oeffentlichen Ports, nie entfernbar), bestehende Verbindungen bleiben erlaubt, geschuetzte
// Adressen stehen vor der Blockliste, und der pauschale Lockdown-Drop steht nur in der
// Lockdown-Tabelle. Statische Pruefung – nftables wird nicht angefasst.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const fwConfig = require('../server/lib/fw/config');
const fwPlan = require('../server/lib/fw/plan');
const { render } = require('../server/lib/fw/render');

const rs = render(fwPlan.buildPlan(fwConfig.defaults(), null, {}));
const input = rs.slice(rs.indexOf('chain input'), rs.indexOf('chain forward'));

test('Standard: SSH, Web und Mail sind oeffentlich; DNS bleibt opt-in', () => {
  const plan = fwPlan.buildPlan(fwConfig.defaults(), null, {});
  assert.deepStrictEqual(plan.sshPorts, [22]);
  for (const p of [80, 443, 25, 110, 143, 465, 587, 993, 995, 4190]) assert.ok(plan.tcpPublic.includes(p), `TCP ${p}`);
  assert.ok(plan.udpPublic.includes(443));
  for (const p of [53, 853]) assert.ok(!plan.tcpPublic.includes(p), `TCP DNS ${p}`);
  assert.ok(!plan.udpPublic.includes(53), 'UDP DNS darf nicht Standard sein');

  const dns = fwPlan.buildPlan(fwConfig.validate({ services: ['dns'] }), null, {});
  for (const p of [53, 853]) assert.ok(dns.tcpPublic.includes(p), `TCP DNS ${p}`);
  assert.ok(dns.udpPublic.includes(53));
});

test('SSH hat eine eigene Accept-Regel vor den oeffentlichen Ports', () => {
  const ssh = input.indexOf('comment "ssh"');
  const pub = input.indexOf('comment "tcp-public"');
  assert.ok(ssh > 0 && pub > ssh);
});

test('Geschuetzte Adressen vor der Blockliste, bestehende Verbindungen erlaubt', () => {
  assert.ok(input.indexOf('@trusted_v4 accept') < input.indexOf('@blackhole_v4 drop'));
  assert.match(input, /ct state established,related accept/);
  assert.match(input, /iif "lo" accept/);
});

test('ICMPv6-Nachbarerkennung erlaubt (sonst faellt IPv6 aus)', () => {
  assert.match(input, /icmpv6 type \{ nd-neighbor-solicit, nd-neighbor-advert/);
});

test('Lockdown-Drop steht nur in der Lockdown-Tabelle des Scripts', () => {
  const FW = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'servnix-firewall.sh'), 'utf8');
  const drops = [...FW.matchAll(/shield-lockdown-drop/g)];
  assert.strictEqual(drops.length, 1);
  assert.ok(FW.slice(0, drops[0].index).lastIndexOf('table inet ${LOCKDOWN_TABLE}') > 0);
  assert.doesNotMatch(rs, /shield-lockdown-drop/);
});
