'use strict';
// Release-Pruefung: SSH bleibt in der Servnix-Firewall immer erreichbar (eigene Regel, unabhaengig von
// der Portliste), bestehende Verbindungen bleiben erlaubt, und der pauschale Lockdown-Drop steht nur in
// der eigenen Lockdown-Tabelle. Statische Pruefung – nftables wird nicht angefasst.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const FW = fs.readFileSync(path.join(__dirname, '..', 'scripts', 'servnix-firewall.sh'), 'utf8');

test('Standard-Portliste enthaelt SSH, 80 und 443', () => {
  assert.match(FW, /ALLOW_TCP_PORTS="\$\{SERVNIX_ALLOW_TCP_PORTS:-22,80,443\}"/);
});

test('SSH hat eine eigene Accept-Regel vor der Portliste; block-port kann sie nicht entfernen', () => {
  const ssh = FW.indexOf('tcp dport ${SSH_PORT} ct state new');
  const ports = FW.indexOf('tcp dport ${ports_set} ct state new');
  assert.ok(ssh > 0 && ports > ssh, 'SSH-Regel fehlt oder steht nach der Portliste');
  const blockPort = FW.slice(FW.indexOf('cmd_block_port()'), FW.indexOf('}', FW.indexOf('rebuild_and_reload', FW.indexOf('cmd_block_port()'))));
  assert.doesNotMatch(blockPort, /SSH_PORT/, 'block-port darf die SSH-Regel nicht anfassen');
});

test('Bestehende Verbindungen bleiben erlaubt (Haupttabelle und Lockdown)', () => {
  assert.ok((FW.match(/ct state established,related accept/g) || []).length >= 2);
});

test('Lockdown-Drop steht nur in der Lockdown-Tabelle', () => {
  const drops = [...FW.matchAll(/shield-lockdown-drop/g)];
  assert.strictEqual(drops.length, 1);
  const before = FW.slice(0, drops[0].index);
  assert.ok(before.lastIndexOf('table inet ${LOCKDOWN_TABLE}') > before.lastIndexOf('table inet '.concat('servnix')), 'Drop ausserhalb der Lockdown-Tabelle');
});
