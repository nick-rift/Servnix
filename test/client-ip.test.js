'use strict';

/**
 * clientIp.js – normalisierte Quell-IP mit Trusted-Proxy-Logik.
 * Reine Einheitstests (keine Netzwerkzugriffe).
 */

const { test } = require('node:test');
const assert = require('node:assert');
const clientIp = require('../server/lib/clientIp');

const req = (remoteAddress, xff) => ({ socket: { remoteAddress }, headers: xff === undefined ? {} : { 'x-forwarded-for': xff } });

test('normalizeIp: IPv4, IPv4-mapped IPv6, Ports', () => {
  assert.strictEqual(clientIp.normalizeIp('203.0.113.9'), '203.0.113.9');
  assert.strictEqual(clientIp.normalizeIp('::ffff:203.0.113.9'), '203.0.113.9');
  assert.strictEqual(clientIp.normalizeIp('::FFFF:203.0.113.9'), '203.0.113.9');
  assert.strictEqual(clientIp.normalizeIp('203.0.113.9:51234'), '203.0.113.9');
  assert.strictEqual(clientIp.normalizeIp(' 203.0.113.9 '), '203.0.113.9');
});

test('normalizeIp: IPv6 kanonisch (klein, komprimiert), Klammern, Port, Zonen-ID', () => {
  assert.strictEqual(clientIp.normalizeIp('2001:0DB8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
  assert.strictEqual(clientIp.normalizeIp('[2001:db8::1]:443'), '2001:db8::1');
  assert.strictEqual(clientIp.normalizeIp('[2001:db8::1]'), '2001:db8::1');
  assert.strictEqual(clientIp.normalizeIp('fe80::1%eth0'), 'fe80::1');
  assert.strictEqual(clientIp.normalizeIp('::1'), '::1');
});

test('normalizeIp: Ungueltiges ergibt null – nie ein erfundener Wert', () => {
  for (const bad of ['', null, undefined, 'unknown', '999.1.1.1', '1.2.3', 'abc::xyz::1', '<script>', 'x'.repeat(500), '1.2.3.4, 5.6.7.8', '010.0.0.1']) {
    assert.strictEqual(clientIp.normalizeIp(bad), null, String(bad).slice(0, 40));
  }
});

test('resolve: ohne TRUSTED_PROXIES wird X-Forwarded-For IGNORIERT (Faelschungsschutz)', () => {
  const r = clientIp.resolve(req('::ffff:198.51.100.20', '203.0.113.66'), { env: {} });
  assert.deepStrictEqual(r, { ip: '198.51.100.20', version: 4, via: 'socket', proxy: null });
});

test('resolve: Header von einem NICHT vertrauenswuerdigen Peer wird ignoriert', () => {
  const r = clientIp.resolve(req('198.51.100.20', '203.0.113.66'), { env: { TRUSTED_PROXIES: '10.0.0.1' } });
  assert.strictEqual(r.ip, '198.51.100.20');
  assert.strictEqual(r.via, 'socket');
});

test('resolve: vertrauenswuerdiger Proxy -> Client-IP aus X-Forwarded-For', () => {
  const r = clientIp.resolve(req('::ffff:127.0.0.1', '203.0.113.66'), { env: { TRUSTED_PROXIES: '127.0.0.1' } });
  assert.deepStrictEqual(r, { ip: '203.0.113.66', version: 4, via: 'x-forwarded-for', proxy: '127.0.0.1' });
});

test('resolve: vom Client vorangestellte (gefaelschte) Eintraege werden nicht verwendet', () => {
  // Client schickt "X-Forwarded-For: 1.1.1.1"; der Proxy haengt die echte Client-IP an.
  const r = clientIp.resolve(req('10.0.0.1', '1.1.1.1, 203.0.113.66'), { env: { TRUSTED_PROXIES: '10.0.0.1' } });
  assert.strictEqual(r.ip, '203.0.113.66');
});

test('resolve: Kette mehrerer Trusted Proxies (CIDR) wird von rechts uebersprungen', () => {
  const r = clientIp.resolve(req('10.0.0.1', '1.1.1.1, 203.0.113.66, 10.0.0.7, 10.0.0.9'), { env: { TRUSTED_PROXIES: '10.0.0.0/24' } });
  assert.strictEqual(r.ip, '203.0.113.66');
  assert.strictEqual(r.proxy, '10.0.0.1');
});

test('resolve: IPv6-Client hinter IPv6-Proxy-Netz', () => {
  const r = clientIp.resolve(req('2001:db8:aa::5', '2001:DB8:0:0:0:0:0:99'), { env: { TRUSTED_PROXIES: '2001:db8:aa::/48' } });
  assert.deepStrictEqual(r, { ip: '2001:db8::99', version: 6, via: 'x-forwarded-for', proxy: '2001:db8:aa::5' });
});

test('resolve: ungueltiger Eintrag beendet die Auswertung (dahinter nichts vertrauen)', () => {
  const r = clientIp.resolve(req('10.0.0.1', '203.0.113.66, kaputt, 10.0.0.2'), { env: { TRUSTED_PROXIES: '10.0.0.0/24' } });
  assert.strictEqual(r.ip, '10.0.0.2', 'naechster vertrauenswuerdiger Hop statt geratener Client-IP');
});

test('resolve: ueberlanger Header oder zu viele Hops werden verworfen', () => {
  const env = { TRUSTED_PROXIES: '10.0.0.1' };
  assert.strictEqual(clientIp.resolve(req('10.0.0.1', '203.0.113.66,'.repeat(300)), { env }).via, 'socket');
  assert.strictEqual(clientIp.resolve(req('10.0.0.1', Array.from({ length: 25 }, () => '203.0.113.66').join(',')), { env }).via, 'socket');
});

test('resolve: alle Hops vertrauenswuerdig -> aeusserster Proxy, kein Absturz bei fehlendem Header', () => {
  const env = { TRUSTED_PROXIES: '10.0.0.0/8' };
  assert.strictEqual(clientIp.resolve(req('10.0.0.1', '10.1.1.1, 10.2.2.2'), { env }).ip, '10.1.1.1');
  assert.strictEqual(clientIp.resolve(req('10.0.0.1'), { env }).ip, '10.0.0.1');
  assert.strictEqual(clientIp.resolve({ socket: {}, headers: {} }, { env }).ip, null);
});

test('parseTrustedProxies: nur gueltige IPs/CIDRs (IPv4+IPv6), Ungueltiges wird gemeldet und ignoriert', () => {
  const r = clientIp.parseTrustedProxies('127.0.0.1, 10.0.0.0/8, 2001:db8::/32, ::1, 999.1.1.1, 10.0.0.0/33, abc, 1.2.3.4/8/9');
  assert.deepStrictEqual(r.entries, ['127.0.0.1', '10.0.0.0/8', '2001:db8::/32', '::1']);
  assert.deepStrictEqual(r.invalid, ['999.1.1.1', '10.0.0.0/33', 'abc', '1.2.3.4/8/9']);
});
