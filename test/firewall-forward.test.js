'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('path');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'servnix-firewall.sh');

// Erzeugt das nft-Regelwerk ueber build_ruleset(), ohne den Dispatch am
// Script-Ende auszufuehren (alles ab der case-Zeile wird entfernt).
function genRuleset(env = {}) {
  const cmd = `set -uo pipefail; source <(sed '/^case /,$d' '${SCRIPT}'); build_ruleset`;
  return execFileSync('bash', ['-c', cmd], { env: { ...process.env, ...env }, encoding: 'utf8' });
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
  // Allow-Ports-Regel vorhanden (konkrete Ports kommen aus der persistenten
  // Datei und variieren je Host - daher nicht fest verdrahtet pruefen).
  assert.match(inp, /tcp dport \{[^}]*\} ct state new/);
  assert.match(inp, /log prefix "servnix-scan-attempt: "/);
});
