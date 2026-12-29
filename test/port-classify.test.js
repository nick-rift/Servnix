'use strict';

const test = require('node:test');
const assert = require('node:assert');
const pc = require('../server/lib/portClassify');

const CTX = { managementPort: 22, dashboardPort: 3000, blockedPorts: [23], allowedPorts: [22, 80, 443, 3000], expected: [22, 80, 443] };

function one(p) { return pc.classifyPort(p, CTX); }

// --- Kategorie-Klassifizierung ---

test('öffentlich gebundener bekannter Dienst -> public, low Risk', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 443, process: 'nginx', pid: 10, unit: 'nginx.service', user: 'www-data' });
  assert.strictEqual(r.binding, 'public');
  assert.strictEqual(r.reachability, 'public');
  assert.strictEqual(r.category, 'public');
  assert.strictEqual(r.risk, 'low');
  assert.strictEqual(r.expected, true);
});

test('Loopback-Port ist nie öffentlich', () => {
  const r = one({ proto: 'tcp', host: '127.0.0.1', port: 3306, process: 'mysqld', pid: 20, user: 'mysql' });
  assert.strictEqual(r.binding, 'loopback');
  assert.strictEqual(r.reachability, 'loopback');
  assert.strictEqual(r.category, 'loopback');
  assert.strictEqual(r.risk, 'info');
});

test('IPv6-Loopback ::1 wird als Loopback erkannt', () => {
  const r = one({ proto: 'tcp', host: '::1', port: 631, process: 'cupsd', pid: 21 });
  assert.strictEqual(r.family, 6);
  assert.strictEqual(r.category, 'loopback');
});

test('IPv6-Wildcard :: ist öffentlich', () => {
  const r = one({ proto: 'tcp', host: '::', port: 443, process: 'nginx', pid: 10, unit: 'nginx.service' });
  assert.strictEqual(r.family, 6);
  assert.strictEqual(r.binding, 'public');
  assert.strictEqual(r.category, 'public');
});

test('LAN-Adresse (192.168.x) -> lan', () => {
  const r = one({ proto: 'tcp', host: '192.168.1.10', port: 445, process: 'smbd', pid: 30, user: 'root' });
  assert.strictEqual(r.binding, 'lan');
  assert.strictEqual(r.category, 'lan');
  assert.strictEqual(r.risk, 'low');
});

test('Container (Docker-Bridge 172.17.x) -> container', () => {
  const r = one({ proto: 'tcp', host: '172.17.0.1', port: 8080, process: 'docker-proxy', pid: 40, container: 'web-1' });
  assert.strictEqual(r.category, 'container');
});

test('Container über cgroup erkannt', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 9000, process: 'app', pid: 41, cgroup: '0::/docker/abc123def456' });
  assert.strictEqual(r.category, 'container');
});

test('unerwarteter öffentlicher Port -> unexpected, high Risk', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 6667, process: 'ircd', pid: 50, unit: 'ircd.service' });
  assert.strictEqual(r.category, 'unexpected');
  assert.strictEqual(r.risk, 'high');
});

test('blockierter Port -> blocked', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 23, process: 'telnetd', pid: 60 });
  assert.strictEqual(r.category, 'blocked');
  assert.strictEqual(r.risk, 'info');
});

test('Management-Port (22) öffentlich -> medium Risk + Flag', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 22, process: 'sshd', pid: 70, unit: 'ssh.service' });
  assert.strictEqual(r.isManagement, true);
  assert.strictEqual(r.risk, 'medium');
});

test('nicht verifizierter öffentlicher Port -> mindestens medium + verified=false', () => {
  const r = one({ proto: 'tcp', host: '0.0.0.0', port: 8443 });
  assert.strictEqual(r.verified, false);
  assert.ok(['medium', 'high'].includes(r.risk));
});

// --- Dedupe + Zusammenfassung ---

test('classifyAll entfernt Duplikate und summarize zählt Kategorien', () => {
  const raw = [
    { proto: 'tcp', host: '0.0.0.0', port: 443, process: 'nginx', unit: 'nginx.service' },
    { proto: 'tcp', host: '0.0.0.0', port: 443, process: 'nginx', unit: 'nginx.service' }, // dup
    { proto: 'tcp', host: '127.0.0.1', port: 3306, process: 'mysqld' },
    { proto: 'tcp', host: '0.0.0.0', port: 6667, process: 'ircd', unit: 'x.service' },
  ];
  const c = pc.classifyAll(raw, CTX);
  assert.strictEqual(c.length, 3, 'Duplikat entfernt');
  const s = pc.summarize(c);
  assert.strictEqual(s.total, 3);
  assert.strictEqual(s.public, 1);
  assert.strictEqual(s.loopback, 1);
  assert.strictEqual(s.unexpected, 1);
});

// --- Suche / Filter / Sortierung ---

const LIST = pc.classifyAll([
  { proto: 'tcp', host: '0.0.0.0', port: 443, process: 'nginx', pid: 10, user: 'www-data', unit: 'nginx.service' },
  { proto: 'tcp', host: '127.0.0.1', port: 3306, process: 'mysqld', pid: 20, user: 'mysql' },
  { proto: 'udp', host: '0.0.0.0', port: 6667, process: 'ircd', pid: 50, unit: 'ircd.service' },
], CTX);

test('filterPorts: Kategorie, Risiko, Protokoll, Familie', () => {
  assert.strictEqual(pc.filterPorts(LIST, { category: 'loopback' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { risk: 'high' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { proto: 'udp' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { family: '4' }).length, 3);
});

test('filterPorts: Suche nach Prozess, Port, User', () => {
  assert.strictEqual(pc.filterPorts(LIST, { query: 'nginx' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { query: '3306' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { query: 'mysql' }).length, 1);
  assert.strictEqual(pc.filterPorts(LIST, { query: 'nichts' }).length, 0);
});

test('sortPorts: nach Port und nach Risiko', () => {
  const byPort = pc.sortPorts(LIST, 'port', 'asc').map((p) => p.port);
  assert.deepStrictEqual(byPort, [443, 3306, 6667]);
  const byRiskDesc = pc.sortPorts(LIST, 'risk', 'desc')[0];
  assert.strictEqual(byRiskDesc.risk, 'high');
});

// --- Schließ-Vorschau: schützt SSH/Management/Dashboard, führt nichts aus ---

test('closePreview schützt SSH/Management', () => {
  const ssh = one({ proto: 'tcp', host: '0.0.0.0', port: 22, process: 'sshd', pid: 70, unit: 'ssh.service' });
  const prev = pc.closePreview(ssh, CTX);
  assert.strictEqual(prev.protected, true);
  assert.ok(prev.protectedReasons.includes('ssh_management'));
  assert.strictEqual(prev.requiresConfirmation, true);
});

test('closePreview schützt Dashboard-Port', () => {
  const dash = one({ proto: 'tcp', host: '0.0.0.0', port: 3000, process: 'node', pid: 99 });
  const prev = pc.closePreview(dash, CTX);
  assert.strictEqual(prev.protected, true);
  assert.ok(prev.protectedReasons.includes('dashboard'));
});

test('closePreview für normalen Port: nicht geschützt, nennt Regel & Dienst, führt nichts aus', () => {
  const p = one({ proto: 'tcp', host: '0.0.0.0', port: 6667, process: 'ircd', pid: 50, unit: 'ircd.service' });
  const prev = pc.closePreview(p, CTX);
  assert.strictEqual(prev.protected, false);
  assert.match(prev.rule, /drop/i);
  assert.strictEqual(prev.affectedUnit, 'ircd.service');
  assert.strictEqual(prev.actionKind, 'close_port');
});
