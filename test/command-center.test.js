'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const http = require('http');

function decisions({ admin = true, reauth = true } = {}) {
  const calls = { reauth: 0 };
  return {
    calls,
    management: () => ({ allowed: admin }),
    user: () => 'admin',
    guard: (req, res) => {
      if (!admin) { res.status(403).json({ error: 'admin-required' }); return false; }
      return true;
    },
    reauth: (req, res, body) => {
      calls.reauth++;
      if (!reauth || !body.password) { res.status(401).json({ error: 'reauth-failed' }); return false; }
      return true;
    },
  };
}

async function appFor(dec) {
  const app = express(); app.use(express.json());
  const runs = [];
  require('../server/lib/commandCenter').mount(app, {
    decisionsApi: dec,
    run: async (action, arg) => { runs.push([action, arg]); return { ok: true, stdout: 'done' }; },
  });
  const srv = http.createServer(app);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const call = async (method, route, body) => {
    const r = await fetch(base + route, { method, headers: { 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  return { srv, runs, call };
}

test('Command-Center: fester Katalog ohne Shell-Eingabe', async () => {
  const dec = decisions(); const x = await appFor(dec);
  try {
    const r = await x.call('GET', '/api/v1/command-center/catalog');
    assert.equal(r.status, 200);
    assert.ok(r.body.commands.some((c) => c.id === 'firewall-internal-add'));
    assert.ok(r.body.commands.some((c) => c.id === 'honeypot-enable'));
    assert.ok(!r.body.commands.some((c) => c.id.includes('shell')));
  } finally { x.srv.close(); }
});

test('Command-Center: Status ist lesend, öffentliche und interne Regeln sind streng validiert', async () => {
  const dec = decisions(); const x = await appFor(dec);
  try {
    assert.equal((await x.call('POST', '/api/v1/command-center/execute', { command: 'firewall-status' })).status, 200);
    assert.deepEqual(x.runs[0], ['status', undefined]);

    const pub = await x.call('POST', '/api/v1/command-center/execute', {
      command: 'firewall-public-add', params: { proto: 'udp', port: 35417 }, approve: true, password: 'ok',
    });
    assert.equal(pub.status, 200);
    assert.deepEqual(x.runs[1], ['allow-udp-port', 35417]);

    const internal = await x.call('POST', '/api/v1/command-center/execute', {
      command: 'firewall-internal-add', params: { proto: 'tcp', port: 3306, network: '192.168.10.0/24' }, approve: true, password: 'ok',
    });
    assert.equal(internal.status, 200);
    assert.deepEqual(x.runs[2], ['allow-internal', ['tcp', 3306, '192.168.10.0/24']]);
    assert.equal(dec.calls.reauth, 2);

    const hp = await x.call('POST', '/api/v1/command-center/execute', {
      command: 'honeypot-enable', params: { port: 2222 }, approve: true, password: 'ok',
    });
    assert.equal(hp.status, 200);
    assert.deepEqual(x.runs[3], ['honeypot-enable', 2222]);
    const hpOff = await x.call('POST', '/api/v1/command-center/execute', {
      command: 'honeypot-disable', params: {}, approve: true, password: 'ok',
    });
    assert.equal(hpOff.status, 200);
    assert.deepEqual(x.runs[4], ['honeypot-disable', undefined]);

    assert.equal((await x.call('POST', '/api/v1/command-center/execute', { command: 'firewall-public-add', params: { proto: 'tcp', port: 0 }, approve: true, password: 'ok' })).status, 400);
    assert.equal((await x.call('POST', '/api/v1/command-center/execute', { command: 'shell', params: { command: 'id' } })).status, 400);
    assert.equal(x.runs.length, 5);
  } finally { x.srv.close(); }
});

test('Command-Center: Änderung ohne Freigabe, ohne Passwort oder ohne Admin wird nicht ausgeführt', async () => {
  const noAdmin = await appFor(decisions({ admin: false }));
  try {
    assert.equal((await noAdmin.call('POST', '/api/v1/command-center/execute', { command: 'firewall-public-add', params: { proto: 'tcp', port: 8080 }, approve: true, password: 'ok' })).status, 403);
    assert.equal(noAdmin.runs.length, 0);
  } finally { noAdmin.srv.close(); }

  const dec = decisions(); const x = await appFor(dec);
  try {
    assert.equal((await x.call('POST', '/api/v1/command-center/execute', { command: 'firewall-public-add', params: { proto: 'tcp', port: 8080 } })).status, 400);
    assert.equal((await x.call('POST', '/api/v1/command-center/execute', { command: 'firewall-public-add', params: { proto: 'tcp', port: 8080 }, approve: true })).status, 401);
    assert.equal(x.runs.length, 0);
  } finally { x.srv.close(); }
});
