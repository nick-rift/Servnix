'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('path');

const CLI = path.join(__dirname, '..', 'server', 'cli-firewall.js');
const fs = require('fs');
const os = require('os');

// Erzeugt das nft-Regelwerk ueber die Firewall-Logik (cli-firewall.js render), mit leerem
// Konfigurationsordner, damit keine Host-Konfiguration einfliesst.
function genRuleset(env = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-fwfwd-'));
  try {
    return execFileSync(process.execPath, ['--no-warnings', CLI, 'render'], {
      env: { ...process.env, SERVNIX_FW_DIR: dir, SERVNIX_ENV_FILES: '/nonexistent.env', SERVNIX_DATA_DIR: dir, ...env }, encoding: 'utf8',
    });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

const forwardChain = (rs) => rs.slice(rs.indexOf('chain forward'), rs.indexOf('chain output'));
const inputChain = (rs) => rs.slice(rs.indexOf('chain input'), rs.indexOf('chain forward'));

test('forward-Kette laesst Container-Bridges durch (Docker/Mailcow-Fix)', () => {
  const fwd = forwardChain(genRuleset());
  // Rueckverkehr stateful erlaubt
  assert.match(fwd, /ct state established,related accept/);
  assert.match(fwd, /ct state invalid drop/);
  // Docker-Default-Bridge und alle Docker-user-networks (inkl. br-mailcow)
  assert.match(fwd, /iifname "docker0" accept/);
  assert.match(fwd, /oifname "docker0" accept/);
  assert.match(fwd, /iifname "br-\*" accept/);
  assert.match(fwd, /oifname "br-\*" accept/);
  // Grundsatz bleibt: default-deny
  assert.match(fwd, /policy drop/);
});

test('zusaetzliche Bridges per SERVNIX_FORWARD_BRIDGES', () => {
  const fwd = forwardChain(genRuleset({ SERVNIX_FORWARD_BRIDGES: 'br-extra,cni0' }));
  assert.match(fwd, /iifname "br-extra" accept/);
  assert.match(fwd, /oifname "br-extra" accept/);
  assert.match(fwd, /iifname "cni0" accept/);
  assert.match(fwd, /oifname "cni0" accept/);
});

test('Container-Forward abschaltbar (SERVNIX_ALLOW_CONTAINER_FORWARD=0)', () => {
  const fwd = forwardChain(genRuleset({ SERVNIX_ALLOW_CONTAINER_FORWARD: '0' }));
  assert.doesNotMatch(fwd, /iifname "br-\*"/);
  assert.doesNotMatch(fwd, /iifname "docker0"/);
  // Rueckverkehr bleibt trotzdem erlaubt (sonst sterben alle Antworten)
  assert.match(fwd, /ct state established,related accept/);
});

test('input-Kette bleibt unveraendert streng (nur erlaubte Ports, default-deny)', () => {
  const inp = inputChain(genRuleset());
  assert.match(inp, /policy drop/);
  // Oeffentliche Ports ueber benannte Mengen (TCP und UDP)
  assert.match(inp, /tcp dport @tcp_public ct state new/);
  assert.match(inp, /udp dport @udp_public accept/);
  assert.match(inp, /log prefix "servnix-scan-attempt: "/);
});
