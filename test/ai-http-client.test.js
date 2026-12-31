'use strict';

/**
 * ai/httpClient.js – TLS-Pruefung, Redirects, Timeout, Groessenlimit, SSRF vor
 * jeder Verbindung, Pinning auf die gepruefte Adresse.
 *
 * Fuer HTTPS erzeugt der Test eine eigene CA + Serverzertifikat (openssl). Die
 * Verbindung wird NACH der SSRF-Pruefung per Test-Seam auf 127.0.0.1 gelenkt.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const https = require('https');
const { execFileSync } = require('child_process');
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const client = require('../server/lib/ai/httpClient');

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-tls-'));
const HOST = 'api.servnix-test.io';
const PUBLIC_IP = '93.184.215.14';
const lookup = async () => [{ address: PUBLIC_IP, family: 4 }];
let ca; let httpsServer; let httpsPort; let httpServer; let httpPort; let selfSigned; let selfPort;
const hits = { https: [], http: [], self: 0 };
const ENV = { NODE_TLS_REJECT_UNAUTHORIZED: '' };

function sh(args) { execFileSync('openssl', args, { cwd: DIR, stdio: 'ignore' }); }

function route(req, res, bucket) {
  bucket.push(`${req.method} ${req.url} host=${req.headers.host}`);
  if (req.url.startsWith('/redirect')) { res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' }); return res.end(); }
  if (req.url.startsWith('/big')) { res.writeHead(200); return res.end('x'.repeat(3 * 1024 * 1024)); }
  if (req.url.startsWith('/hang')) return; // antwortet nie
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ ok: true, echoLen: body.length })); });
}

before(async () => {
  sh(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=Servnix Test CA', '-keyout', 'ca.key', '-out', 'ca.crt']);
  sh(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${HOST}`, '-keyout', 'srv.key', '-out', 'srv.csr']);
  fs.writeFileSync(path.join(DIR, 'ext.cnf'), `subjectAltName=DNS:${HOST}\n`);
  sh(['x509', '-req', '-in', 'srv.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '2', '-extfile', 'ext.cnf', '-out', 'srv.crt']);
  sh(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', `/CN=${HOST}`, '-addext', `subjectAltName=DNS:${HOST}`, '-keyout', 'self.key', '-out', 'self.crt']);
  ca = fs.readFileSync(path.join(DIR, 'ca.crt'));
  httpsServer = https.createServer({ key: fs.readFileSync(path.join(DIR, 'srv.key')), cert: fs.readFileSync(path.join(DIR, 'srv.crt')) }, (q, s) => route(q, s, hits.https));
  selfSigned = https.createServer({ key: fs.readFileSync(path.join(DIR, 'self.key')), cert: fs.readFileSync(path.join(DIR, 'self.crt')) }, (q, s) => { hits.self++; s.end('{}'); });
  httpServer = http.createServer((q, s) => route(q, s, hits.http));
  await Promise.all([
    new Promise((r) => httpsServer.listen(0, '127.0.0.1', r)),
    new Promise((r) => selfSigned.listen(0, '127.0.0.1', r)),
    new Promise((r) => httpServer.listen(0, '127.0.0.1', r)),
  ]);
  httpsPort = httpsServer.address().port; selfPort = selfSigned.address().port; httpPort = httpServer.address().port;
});

after(() => {
  for (const s of [httpsServer, selfSigned, httpServer]) { try { s.closeAllConnections(); s.close(); } catch { /* egal */ } }
  fs.rmSync(DIR, { recursive: true, force: true });
});

const cloud = (p, extra = {}) => client.request({
  url: `https://${HOST}:${extra.port || httpsPort}${p}`, kind: 'cloud', method: 'POST', body: '{"a":1}', timeoutMs: 3000,
  env: { ...ENV, AI_ALLOWED_PORTS: String(extra.port || httpsPort), ...(extra.env || {}) },
  deps: { lookup, ca: extra.noCa ? undefined : ca, _testConnectAddress: '127.0.0.1' },
});

test('HTTPS: gueltiges Zertifikat fuer den Hostnamen -> Antwort; SNI/Host ist der Name, nicht die IP', async () => {
  const r = await cloud('/v1/chat');
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(JSON.parse(r.body), { ok: true, echoLen: 7 });
  assert.match(hits.https.at(-1), new RegExp(`host=${HOST.replace(/\./g, '\\.')}:${httpsPort}`));
});

test('HTTPS: Zertifikat einer unbekannten CA wird abgelehnt (Pruefung ist an)', async () => {
  await assert.rejects(cloud('/v1/chat', { noCa: true }), (e) => e.code === 'tls-error');
});

test('HTTPS: selbstsigniertes Zertifikat wird abgelehnt, der Server sieht keine Anfrage', async () => {
  await assert.rejects(cloud('/v1/chat', { port: selfPort, noCa: true }), (e) => e.code === 'tls-error');
  assert.strictEqual(hits.self, 0);
});

test('HTTPS: falscher Hostname im Zertifikat wird abgelehnt', async () => {
  await assert.rejects(client.request({
    url: `https://other.servnix-test.io:${httpsPort}/v1`, kind: 'cloud', body: '{}', timeoutMs: 3000,
    env: { ...ENV, AI_ALLOWED_PORTS: String(httpsPort) }, deps: { lookup, ca, _testConnectAddress: '127.0.0.1' },
  }), (e) => e.code === 'tls-error');
});

test('NODE_TLS_REJECT_UNAUTHORIZED=0 -> jede Cloud-Anfrage wird verweigert, bevor eine Verbindung entsteht', async () => {
  const before = hits.https.length;
  await assert.rejects(cloud('/v1/chat', { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }), (e) => e.code === 'tls-verification-disabled');
  assert.strictEqual(hits.https.length, before);
});

test('Redirects werden nie verfolgt (auch nicht auf Metadata-Adressen)', async () => {
  const before = hits.https.length;
  await assert.rejects(cloud('/redirect'), (e) => e.code === 'redirect-blocked');
  assert.strictEqual(hits.https.length, before + 1, 'genau eine Anfrage, kein Folge-Request');
});

test('Timeout und Antwortgroessen-Limit', async () => {
  const t0 = Date.now();
  await assert.rejects(client.request({ url: `https://${HOST}:${httpsPort}/hang`, kind: 'cloud', body: '{}', timeoutMs: 300,
    env: { ...ENV, AI_ALLOWED_PORTS: String(httpsPort) }, deps: { lookup, ca, _testConnectAddress: '127.0.0.1' } }), (e) => e.code === 'timeout');
  assert.ok(Date.now() - t0 < 2500);
  await assert.rejects(cloud('/big'), (e) => e.code === 'response-too-large');
});

test('SSRF: interne Ziele werden vor jeder Verbindung blockiert (127.0.0.1, DNS -> privat, http)', async () => {
  const before = hits.https.length;
  await assert.rejects(client.request({ url: `https://127.0.0.1:${httpsPort}/`, kind: 'cloud', env: { ...ENV, AI_ALLOWED_PORTS: String(httpsPort) } }),
    (e) => e.code === 'ssrf-blocked' && e.detail === 'ip-blocked:loopback');
  await assert.rejects(client.request({ url: `https://${HOST}:${httpsPort}/`, kind: 'cloud', env: { ...ENV, AI_ALLOWED_PORTS: String(httpsPort) },
    deps: { lookup: async () => [{ address: '192.168.178.1', family: 4 }], _testConnectAddress: '127.0.0.1' } }),
  (e) => e.code === 'ssrf-blocked' && e.detail === 'ip-blocked:private');
  await assert.rejects(client.request({ url: `http://${HOST}/`, kind: 'cloud', env: ENV, deps: { lookup } }), (e) => e.detail === 'scheme-not-allowed');
  assert.strictEqual(hits.https.length, before, 'keine einzige Verbindung zum Testserver');
});

test('Pinning: Verbindung geht an die gepruefte Adresse, der Hostname wird nicht erneut aufgeloest', () => {
  const opts = client._buildOptions({ url: new URL(`https://${HOST}/v1/chat`), hostname: HOST, address: PUBLIC_IP, family: 4, port: 443, ipLiteral: false },
    { method: 'POST', headers: {}, body: '{}' });
  assert.strictEqual(opts.host, PUBLIC_IP);
  assert.strictEqual(opts.servername, HOST);
  assert.strictEqual(opts.rejectUnauthorized, true);
  assert.strictEqual(opts.minVersion, 'TLSv1.2');
  assert.strictEqual(opts.agent, false);
  opts.lookup('evil.example', {}, (err, addr) => assert.strictEqual(addr, PUBLIC_IP));
  opts.lookup('evil.example', { all: true }, (err, list) => assert.deepStrictEqual(list, [{ address: PUBLIC_IP, family: 4 }]));
});

test('Ollama lokal: http://127.0.0.1 nur mit Freigabe; Redirect blockiert; ohne Freigabe keine Verbindung', async () => {
  const env = { AI_OLLAMA_ALLOWED: 'true', AI_OLLAMA_PORT: String(httpPort) };
  const r = await client.request({ url: `http://127.0.0.1:${httpPort}/api/chat`, kind: 'local-ollama', body: '{}', env, timeoutMs: 3000 });
  assert.strictEqual(r.status, 200);
  await assert.rejects(client.request({ url: `http://127.0.0.1:${httpPort}/redirect`, kind: 'local-ollama', body: '{}', env, timeoutMs: 3000 }), (e) => e.code === 'redirect-blocked');
  const n = hits.http.length;
  await assert.rejects(client.request({ url: `http://127.0.0.1:${httpPort}/api/chat`, kind: 'local-ollama', body: '{}', env: { AI_OLLAMA_PORT: String(httpPort) } }),
    (e) => e.code === 'ssrf-blocked' && e.detail === 'ollama-not-allowed');
  await assert.rejects(client.request({ url: `http://localhost:${httpPort}/api/chat`, kind: 'local-ollama', body: '{}', env }),
    (e) => e.detail === 'ollama-host-must-be-127.0.0.1');
  assert.strictEqual(hits.http.length, n);
});

test('Fehler enthalten weder Request-Header noch Body (Keys)', async () => {
  const key = ['sk-test', 'SERVNIXGEHEIM', 'NOT', 'A', 'REAL', 'KEY'].join('-');
  try {
    await client.request({ url: `https://${HOST}:${httpsPort}/v1`, kind: 'cloud', headers: { Authorization: `Bearer ${key}` }, body: JSON.stringify({ key }),
      env: { ...ENV, AI_ALLOWED_PORTS: String(httpsPort) }, deps: { lookup, _testConnectAddress: '127.0.0.1' } });
    assert.fail('haette scheitern muessen');
  } catch (e) {
    assert.ok(!JSON.stringify({ m: e.message, c: e.code, d: e.detail, s: String(e.stack) }).includes('SERVNIXGEHEIM'));
  }
});
