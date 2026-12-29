'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const blocklist = require('../server/lib/blocklist');

test('Blockliste akzeptiert IPv4 und IPv6 und waehlt das passende nftables-Set', () => {
  assert.equal(blocklist.isValidIp('198.51.100.10'), true);
  assert.equal(blocklist.isValidIp('2001:db8::10'), true);
  assert.equal(blocklist.blackholeSetForIp('198.51.100.10'), 'blackhole_v4');
  assert.equal(blocklist.blackholeSetForIp('2001:db8::10'), 'blackhole_v6');
});

test('Ungueltige oder private IPv6-Adressen werden nicht als Angreifer gesperrt', () => {
  assert.equal(blocklist.isValidIp('not-an-ip'), false);
  assert.equal(blocklist.blackholeSetForIp('not-an-ip'), null);
  assert.equal(blocklist.isPrivateOrLoopback('::1'), true);
  assert.equal(blocklist.isPrivateOrLoopback('fd00::10'), true);
  assert.equal(blocklist.isPrivateOrLoopback('fe80::10'), true);
  assert.equal(blocklist.isPrivateOrLoopback('2001:db8::10'), false);
});

