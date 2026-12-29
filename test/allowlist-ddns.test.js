'use strict';

/**
 * Tests fuer die DDNS-Hostname-Allowlist (wechselnde Provider-IP).
 * Deterministisch: kein echtes DNS - der Cache wird ueber einen bekannten
 * Hostnamen geprueft, der NICHT aufgeloest ist (darf nie matchen), und die
 * IP/CIDR/Praefix-Logik bleibt unveraendert gueltig.
 */

const { test } = require('node:test');
const assert = require('node:assert');
const allowlist = require('../server/lib/allowlist');

test('isHostname erkennt DDNS-Namen, nicht IP/CIDR/Praefix', () => {
  assert.equal(allowlist.isHostname('zuhause.duckdns.org'), true);
  assert.equal(allowlist.isHostname('203.0.113.5'), false);
  assert.equal(allowlist.isHostname('203.0.113.0/24'), false);
  assert.equal(allowlist.isHostname('203.0.113.'), false);
  assert.equal(allowlist.isHostname('2001:db8::1'), false);
});

test('nicht aufgelöster Hostname matcht NIE (kein Fehlalarm)', () => {
  process.env.GUARD_ALLOWLIST = 'nie-aufgeloest.example.invalid';
  assert.equal(allowlist.isAllowlisted('203.0.113.5'), false);
});

test('IP/CIDR/Präfix funktionieren neben Hostnamen weiter', () => {
  process.env.GUARD_ALLOWLIST = 'zuhause.duckdns.org,10.0.0.0/8,198.51.100.';
  assert.equal(allowlist.isAllowlisted('10.1.2.3'), true);
  assert.equal(allowlist.isAllowlisted('198.51.100.9'), true);
  assert.equal(allowlist.isAllowlisted('8.8.8.8'), false);
});

test('toNftAddr: Hostname -> null (wird über resolvedIps expandiert)', () => {
  assert.equal(allowlist.toNftAddr('zuhause.duckdns.org'), null);
  assert.equal(allowlist.toNftAddr('198.51.100.'), '198.51.100.0/24');
});

test('refreshHostnames (injizierter Resolver): DDNS-Name matcht aktuelle IP', async () => {
  process.env.GUARD_ALLOWLIST = 'zuhause.duckdns.org,10.0.0.0/8';
  // Fake-Resolver simuliert die aktuelle Provider-IP, ohne echtes DNS.
  const fake = {
    resolve4: async (n) => (n === 'zuhause.duckdns.org' ? ['83.135.42.7'] : []),
    resolve6: async () => { throw new Error('kein AAAA'); },
  };
  const res = await allowlist.refreshHostnames(fake);
  assert.ok(res.find((r) => r.name === 'zuhause.duckdns.org' && r.ips.includes('83.135.42.7')));
  assert.equal(allowlist.isAllowlisted('83.135.42.7'), true, 'aktuelle IP ist freigeschaltet');
  assert.equal(allowlist.isAllowlisted('83.135.42.8'), false, 'andere IP nicht');

  // IP wechselt (Provider) -> nach erneutem Refresh matcht nur noch die neue IP.
  const fake2 = { resolve4: async () => ['83.135.99.1'], resolve6: async () => [] };
  await allowlist.refreshHostnames(fake2);
  assert.equal(allowlist.isAllowlisted('83.135.99.1'), true, 'neue IP freigeschaltet');
  assert.equal(allowlist.isAllowlisted('83.135.42.7'), false, 'alte IP nicht mehr');
  // nft-Liste enthält die aufgelöste IP (Lockdown sperrt den Admin nie aus)
  process.env.SHIELD_ALLOW = 'zuhause.duckdns.org';
  assert.ok(allowlist.shieldNftList().includes('83.135.99.1'));
  process.env.GUARD_ALLOWLIST = '';
  process.env.SHIELD_ALLOW = '';
});

test('unauflösbarer Name bricht nicht und matcht nicht (DNS-Störung = kein Aussperren)', async () => {
  process.env.GUARD_ALLOWLIST = 'kaputt.example.invalid';
  const fake = { resolve4: async () => { throw new Error('NXDOMAIN'); }, resolve6: async () => { throw new Error('NXDOMAIN'); } };
  await allowlist.refreshHostnames(fake); // darf nicht werfen
  assert.equal(allowlist.isAllowlisted('1.2.3.4'), false);
  process.env.GUARD_ALLOWLIST = '';
});
