'use strict';

/**
 * ai/urlGuard.js – SSRF-Schutz: IPv4, IPv6, DNS-Aufloesung, Schreibweisen,
 * Ports, interne Namen, Proxmox/eigene Adressen, Ollama nur 127.0.0.1.
 */

const { test } = require('node:test');
const assert = require('node:assert');
const g = require('../server/lib/ai/urlGuard');

const ENV = {};
const lookupOf = (...addrs) => { const calls = []; const fn = async (host) => { calls.push(host); return addrs.map((a) => ({ address: a, family: a.includes(':') ? 6 : 4 })); }; fn.calls = calls; return fn; };

test('IPv4: interne, reservierte und Metadata-Bereiche werden erkannt', () => {
  const cases = {
    '127.0.0.1': 'loopback', '127.255.255.254': 'loopback', '10.1.2.3': 'private', '172.16.0.1': 'private',
    '172.31.255.255': 'private', '192.168.178.20': 'private', '169.254.1.1': 'link-local', '169.254.169.254': 'metadata',
    '100.100.100.200': 'metadata', '168.63.129.16': 'metadata', '100.64.0.1': 'cgnat', '0.0.0.0': 'unspecified',
    '224.0.0.1': 'multicast', '255.255.255.255': 'reserved', '198.18.0.1': 'benchmark', '192.0.2.1': 'documentation',
  };
  for (const [ip, cat] of Object.entries(cases)) assert.strictEqual(g.classifyIp(ip), cat, ip);
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '172.15.255.255', '100.128.0.1', '193.0.0.1']) assert.strictEqual(g.classifyIp(ip), null, ip);
});

test('IPv6: Loopback, ULA, Link-Local, Metadata, eingebettetes IPv4 und Nicht-Global-Unicast werden erkannt', () => {
  const cases = {
    '::1': 'loopback', '::': 'unspecified', 'fc00::1': 'private', 'fd12:3456::1': 'private', 'fe80::1': 'link-local',
    'febf::1': 'link-local', 'fec0::1': 'site-local', 'ff02::1': 'multicast', 'fd00:ec2::254': 'metadata',
    '::ffff:127.0.0.1': 'ipv4-mapped', '::ffff:8.8.8.8': 'ipv4-mapped', '::ffff:7f00:1': 'ipv4-mapped',
    '::127.0.0.1': 'ipv4-compatible', '64:ff9b::a9fe:a9fe': 'nat64', '2002:a9fe:a9fe::1': '6to4', '2001:0:4136::1': 'teredo',
    '2001:db8::1': 'documentation', '100::1': 'reserved', '3fff::1': 'documentation',
  };
  for (const [ip, cat] of Object.entries(cases)) assert.strictEqual(g.classifyIp(ip), cat, ip);
  for (const ip of ['2606:4700:4700::1111', '2a00:1450:4001:82a::200e', '2600::1']) assert.strictEqual(g.classifyIp(ip), null, ip);
  assert.strictEqual(g.classifyIp('kein-ip'), 'invalid');
});

test('Cloud: nur https, keine Zugangsdaten, kein Query/Fragment, nur erlaubte Ports', () => {
  assert.strictEqual(g.checkUrl('http://api.example.com/v1', { env: ENV }).reason, 'scheme-not-allowed');
  assert.strictEqual(g.checkUrl('ftp://api.example.com', { env: ENV }).reason, 'scheme-not-allowed');
  assert.strictEqual(g.checkUrl('file:///etc/passwd', { env: ENV }).reason, 'scheme-not-allowed');
  assert.strictEqual(g.checkUrl('https://user:pw@api.provider.io/v1', { env: ENV }).reason, 'credentials-in-url');
  assert.strictEqual(g.checkUrl('https://api.provider.io/v1?x=1', { env: ENV }).reason, 'query-not-allowed');
  assert.strictEqual(g.checkUrl('https://api.provider.io/v1#a', { env: ENV }).reason, 'query-not-allowed');
  assert.strictEqual(g.checkUrl('https://api.provider.io:8443/v1', { env: ENV }).reason, 'port-not-allowed');
  assert.ok(g.checkUrl('https://api.provider.io:8443/v1', { env: { AI_ALLOWED_PORTS: '8443' } }).ok);
  assert.strictEqual(g.checkUrl('https://api.provider.io:8006/', { env: { AI_ALLOWED_PORTS: '8006' } }).reason, 'port-not-allowed', 'Proxmox-Port nie');
  assert.strictEqual(g.checkUrl('https://api.provider.io/\u0000', { env: ENV }).reason, 'invalid-url');
  assert.strictEqual(g.checkUrl('https://' + 'a'.repeat(3000) + '.io', { env: ENV }).reason, 'invalid-url');
  assert.ok(g.checkUrl('https://api.provider.io/v1', { env: ENV }).ok);
});

test('Cloud: alle IP-Schreibweisen fuer Loopback/Metadata werden normalisiert und abgelehnt', () => {
  for (const u of ['https://127.0.0.1/', 'https://2130706433/', 'https://0x7f000001/', 'https://0177.0.0.1/', 'https://0x7f.1/',
    'https://127.1/', 'https://[::1]/', 'https://[::ffff:127.0.0.1]/', 'https://[::ffff:7f00:1]/', 'https://169.254.169.254/',
    'https://0xa9fea9fe/', 'https://[fd00:ec2::254]/', 'https://[fe80::1]/', 'https://10.0.0.1/', 'https://[fd00::1]/',
    'https://192.168.1.10:443/', 'https://0/', 'https://[::]/']) {
    const r = g.checkUrl(u, { env: ENV });
    assert.strictEqual(r.ok, false, u);
    assert.match(r.reason, /^ip-blocked:|^hostname-not-allowed$/, u);
  }
});

test('Cloud: interne Hostnamen werden ohne DNS abgelehnt', () => {
  for (const h of ['localhost', 'proxmox', 'pve.local', 'pve.lan', 'nas.home.arpa', 'api.internal', 'x.localhost', 'metadata.google.internal', 'router.home', 'host.localdomain', 'localhost.']) {
    const r = g.checkUrl(`https://${h}/v1`, { env: ENV });
    assert.strictEqual(r.ok, false, h);
  }
});

test('Cloud: Proxmox und eigene Infrastruktur per AI_BLOCKED_HOSTS (IP, CIDR, Name) und Management-Allowlist gesperrt', async () => {
  const env = { AI_BLOCKED_HOSTS: '203.0.113.0/24,pve.example.net,2606:4700::/32', GUARD_ALLOWLIST: '198.51.100.7' };
  assert.strictEqual(g.checkUrl('https://pve.example.net/', { env }).reason, 'hostname-blocked:configured');
  assert.strictEqual((await g.resolveAndCheck('https://api.provider.io/', { env, lookup: lookupOf('2606:4700:4700::1111') })).reason, 'ip-blocked:configured');
  // 198.51.100.7 ist Dokumentationsnetz -> schon allgemein gesperrt; eigener Test fuer Allowlist mit oeffentlicher IP:
  const env2 = { GUARD_ALLOWLIST: '93.184.215.14' };
  assert.strictEqual((await g.resolveAndCheck('https://api.provider.io/', { env: env2, lookup: lookupOf('93.184.215.14') })).reason, 'ip-blocked:configured');
});

test('DNS: alle Adressen muessen oeffentlich sein; genau ein Lookup; gepruefte Adresse wird zurueckgegeben', async () => {
  const ok = lookupOf('93.184.215.14', '2606:2800:21f:cb07:6820:80da:af6b:8b2c');
  const r = await g.resolveAndCheck('https://api.provider.io/v1', { env: ENV, lookup: ok });
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.address, '93.184.215.14');
  assert.deepStrictEqual(ok.calls, ['api.provider.io']);

  const mixed = await g.resolveAndCheck('https://api.provider.io/v1', { env: ENV, lookup: lookupOf('93.184.215.14', '10.0.0.5') });
  assert.deepStrictEqual([mixed.ok, mixed.reason, mixed.blockedAddress], [false, 'ip-blocked:private', '10.0.0.5']);
  const v6 = await g.resolveAndCheck('https://api.provider.io/v1', { env: ENV, lookup: lookupOf('::ffff:169.254.169.254') });
  assert.strictEqual(v6.reason, 'ip-blocked:ipv4-mapped');
  const meta = await g.resolveAndCheck('https://api.provider.io/v1', { env: ENV, lookup: lookupOf('169.254.169.254') });
  assert.strictEqual(meta.reason, 'ip-blocked:metadata');
});

test('DNS-Rebinding: der zweite (boesartige) Lookup-Wert wird nie verwendet', async () => {
  let n = 0;
  const rebinding = async () => (n++ === 0 ? [{ address: '93.184.215.14', family: 4 }] : [{ address: '127.0.0.1', family: 4 }]);
  const r = await g.resolveAndCheck('https://rebind.provider.io/', { env: ENV, lookup: rebinding });
  assert.strictEqual(r.address, '93.184.215.14');
  assert.strictEqual(n, 1, 'genau ein Lookup – der HTTP-Client verbindet mit r.address, nicht mit dem Namen');
});

test('DNS: Fehler, leeres Ergebnis und Zeitueberschreitung werden abgelehnt (fail-closed)', async () => {
  assert.strictEqual((await g.resolveAndCheck('https://a.provider.io/', { env: ENV, lookup: async () => { throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); } })).reason, 'dns-failed');
  assert.strictEqual((await g.resolveAndCheck('https://a.provider.io/', { env: ENV, lookup: async () => [] })).reason, 'dns-empty');
  const t0 = Date.now();
  const slow = await g.resolveAndCheck('https://a.provider.io/', { env: ENV, dnsTimeoutMs: 50, lookup: () => new Promise(() => {}) });
  assert.strictEqual(slow.reason, 'dns-timeout');
  assert.ok(Date.now() - t0 < 2000);
});

test('Ollama: nur mit AI_OLLAMA_ALLOWED=true und exakt http://127.0.0.1:<erlaubter Port>', async () => {
  const k = { kind: 'local-ollama' };
  assert.strictEqual(g.checkUrl('http://127.0.0.1:11434', { ...k, env: {} }).reason, 'ollama-not-allowed');
  const env = { AI_OLLAMA_ALLOWED: 'true' };
  assert.ok(g.checkUrl('http://127.0.0.1:11434', { ...k, env }).ok);
  for (const [u, reason] of [
    ['http://localhost:11434', 'ollama-host-must-be-127.0.0.1'], ['http://[::1]:11434', 'ollama-host-must-be-127.0.0.1'],
    ['http://192.168.1.5:11434', 'ollama-host-must-be-127.0.0.1'], ['http://127.0.0.2:11434', 'ollama-host-must-be-127.0.0.1'],
    ['http://2130706433:11434', null], ['https://127.0.0.1:11434', 'scheme-not-allowed'], ['http://127.0.0.1:8006', 'port-not-allowed'],
    ['http://127.0.0.1:22', 'port-not-allowed'], ['http://127.0.0.1:11435', 'port-not-allowed'], ['http://u:p@127.0.0.1:11434', 'credentials-in-url'],
  ]) {
    const r = g.checkUrl(u, { ...k, env });
    if (reason === null) assert.ok(r.ok, `${u} normalisiert auf 127.0.0.1`);
    else assert.strictEqual(r.reason, reason, u);
  }
  assert.ok(g.checkUrl('http://127.0.0.1:11500', { ...k, env: { ...env, AI_OLLAMA_PORT: '11500' } }).ok);
  assert.strictEqual(g.checkUrl('http://127.0.0.1:3000', { ...k, env: { ...env, AI_OLLAMA_PORT: '3000', PORT: '3000' } }).reason, 'port-not-allowed', 'nie der Dashboard-Port');
  const r = await g.resolveAndCheck('http://127.0.0.1:11434', { ...k, env, lookup: () => { throw new Error('darf nicht aufgerufen werden'); } });
  assert.deepStrictEqual([r.ok, r.address], [true, '127.0.0.1']);
});

test('Lokaler OpenAI-kompatibler Server (LM Studio/vLLM): nur per Environment, exakt 127.0.0.1 und expliziter Port', () => {
  const k = { kind: 'local-openai-compatible' };
  assert.strictEqual(g.checkUrl('http://127.0.0.1:1234/v1', { ...k, env: {} }).reason, 'local-not-allowed');
  assert.strictEqual(g.checkUrl('http://127.0.0.1:1234/v1', { ...k, env: { AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED: 'true' } }).reason, 'port-not-allowed', 'kein Standardport');
  const env = { AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED: 'true', AI_LOCAL_OPENAI_COMPATIBLE_PORT: '1234' };
  assert.ok(g.checkUrl('http://127.0.0.1:1234/v1', { ...k, env }).ok);
  assert.strictEqual(g.checkUrl('http://192.168.1.20:1234/v1', { ...k, env }).reason, 'local-host-must-be-127.0.0.1');
  assert.strictEqual(g.checkUrl('http://localhost:1234/v1', { ...k, env }).reason, 'local-host-must-be-127.0.0.1');
  assert.strictEqual(g.checkUrl('http://127.0.0.1:8000/v1', { ...k, env }).reason, 'port-not-allowed');
});

test('inCidr: IPv4 und IPv6', () => {
  assert.ok(g.inCidr('10.0.0.5', '10.0.0.0/8'));
  assert.ok(!g.inCidr('11.0.0.5', '10.0.0.0/8'));
  assert.ok(g.inCidr('2001:db8:aa::1', '2001:db8:aa::/48'));
  assert.ok(!g.inCidr('2001:db8:ab::1', '2001:db8:aa::/48'));
  assert.ok(!g.inCidr('10.0.0.1', '2001:db8::/32'));
});
