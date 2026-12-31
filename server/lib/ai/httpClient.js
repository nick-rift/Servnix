'use strict';

/**
 * ai/httpClient.js – der EINZIGE Weg, auf dem Servnix einen KI-Provider anspricht.
 *
 * Harte Eigenschaften:
 *   - Vor jeder Anfrage: SSRF-Pruefung inkl. DNS (urlGuard.resolveAndCheck).
 *   - Verbunden wird mit genau der geprueften IP (host = Adresse, kein zweiter
 *     DNS-Lookup); TLS-Name (SNI) und Zertifikatspruefung laufen gegen den
 *     urspruenglichen Hostnamen.
 *   - TLS-Zertifikatspruefung ist immer an (rejectUnauthorized: true, TLS >= 1.2).
 *     Ist NODE_TLS_REJECT_UNAUTHORIZED=0 gesetzt, wird JEDE Cloud-Anfrage
 *     verweigert, statt still unsicher zu verbinden.
 *   - Redirects werden nie verfolgt (3xx = Fehler 'redirect-blocked').
 *   - Gesamt-Timeout, Antwortgroessen-Limit, kein Keep-Alive-Pool, kein Proxy.
 *   - Fehlermeldungen enthalten nie Header oder Body der Anfrage (Keys!).
 *
 * Das Modul fuehrt keine Shell-Befehle aus und aendert nichts am System.
 */

const http = require('http');
const https = require('https');
const urlGuard = require('./urlGuard');

const DEFAULT_TIMEOUT_MS = 30000;
const MAX_TIMEOUT_MS = 120000;
const DEFAULT_MAX_BYTES = 1024 * 1024;

class AiHttpError extends Error {
  constructor(code, detail) {
    super(code);
    this.code = code;
    this.detail = detail || null;
  }
}

function tlsVerificationDisabled(env) {
  return String((env && env.NODE_TLS_REJECT_UNAUTHORIZED) ?? process.env.NODE_TLS_REJECT_UNAUTHORIZED ?? '') === '0';
}

/** Baut die Request-Optionen: Ziel ist immer die gepruefte Adresse. */
function buildOptions(checked, { method, headers, body, ca, connectAddress }) {
  const u = checked.url;
  const isHttps = u.protocol === 'https:';
  const hostHeader = checked.ipLiteral && checked.family === 6 ? `[${checked.hostname}]` : checked.hostname;
  const defaultPort = isHttps ? 443 : 80;
  const opts = {
    protocol: u.protocol,
    host: connectAddress || checked.address,
    family: checked.family,
    port: checked.port,
    path: (u.pathname || '/') ,
    method,
    agent: false,
    headers: {
      ...headers,
      Host: checked.port === defaultPort ? hostHeader : `${hostHeader}:${checked.port}`,
      'Content-Length': body ? Buffer.byteLength(body) : 0,
      Connection: 'close',
    },
    // Kein Lookup nach Namen: host ist bereits die gepruefte IP.
    lookup: (_name, o, cb) => {
      const done = typeof o === 'function' ? o : cb;
      const all = typeof o === 'object' && o && o.all;
      const a = connectAddress || checked.address;
      if (all) done(null, [{ address: a, family: checked.family }]);
      else done(null, a, checked.family);
    },
  };
  if (isHttps) {
    opts.rejectUnauthorized = true;
    opts.minVersion = 'TLSv1.2';
    if (!checked.ipLiteral) opts.servername = checked.hostname;
    if (ca) opts.ca = ca; // nur Tests: zusaetzlicher Vertrauensanker, Pruefung bleibt an
  }
  return opts;
}

/**
 * @param {object} o
 * @param {string} o.url         Ziel-URL (Basis-URL + Pfad)
 * @param {'cloud'|'local-ollama'|'local-openai-compatible'} o.kind
 * @param {string} [o.method]    'POST' | 'GET'
 * @param {object} [o.headers]
 * @param {string} [o.body]
 * @param {number} [o.timeoutMs]
 * @param {number} [o.maxBytes]
 * @param {object} [o.env]
 * @param {object} [o.deps]      nur fuer Tests: { lookup, ca, _testConnectAddress }.
 *                              _testConnectAddress lenkt die TCP-Verbindung NACH der
 *                              SSRF-Pruefung auf einen lokalen Testserver um; sie ist
 *                              weder per Konfiguration noch per API erreichbar.
 * @returns {Promise<{status:number, body:string, contentType:string|null}>}
 */
async function request(o) {
  const env = o.env || process.env;
  const kind = o.kind;
  const method = o.method === 'GET' ? 'GET' : 'POST';
  const timeoutMs = Math.min(Math.max(1, Number(o.timeoutMs) || DEFAULT_TIMEOUT_MS), MAX_TIMEOUT_MS);
  const maxBytes = Math.max(1024, Number(o.maxBytes) || DEFAULT_MAX_BYTES);
  const deps = o.deps || {};

  if (kind === 'cloud' && tlsVerificationDisabled(env)) throw new AiHttpError('tls-verification-disabled');
  const checked = await urlGuard.resolveAndCheck(o.url, { kind, env, lookup: deps.lookup });
  if (!checked.ok) throw new AiHttpError('ssrf-blocked', checked.reason);
  if (kind === 'cloud' && checked.url.protocol !== 'https:') throw new AiHttpError('ssrf-blocked', 'scheme-not-allowed');

  const opts = buildOptions(checked, { method, headers: o.headers || {}, body: o.body, ca: deps.ca, connectAddress: deps._testConnectAddress });
  const lib = checked.url.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err); else resolve(val);
    };
    const req = lib.request(opts, (res) => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400) {
        res.resume();
        req.destroy();
        return finish(new AiHttpError('redirect-blocked', `HTTP ${status}`));
      }
      const chunks = []; let size = 0;
      res.on('data', (c) => {
        size += c.length;
        if (size > maxBytes) { req.destroy(); finish(new AiHttpError('response-too-large')); return; }
        chunks.push(c);
      });
      res.on('end', () => finish(null, { status, body: Buffer.concat(chunks).toString('utf8'), contentType: res.headers['content-type'] || null }));
      res.on('error', () => finish(new AiHttpError('network-error')));
    });
    const timer = setTimeout(() => { req.destroy(); finish(new AiHttpError('timeout')); }, timeoutMs);
    if (timer.unref) timer.unref();
    req.on('error', (e) => {
      const c = String((e && e.code) || '');
      const tls = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS|SSL|ALTNAME|HOSTNAME/i.test(c) || /certificate|altname/i.test(String(e && e.message));
      finish(new AiHttpError(tls ? 'tls-error' : 'network-error', c || null));
    });
    if (o.body) req.write(o.body);
    req.end();
  });
}

module.exports = { request, AiHttpError, tlsVerificationDisabled, _buildOptions: buildOptions, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS };
