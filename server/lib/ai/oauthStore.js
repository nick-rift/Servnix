'use strict';

/**
 * ai/oauthStore.js – agent-only credentials for official provider OAuth flows.
 *
 * OAuth tokens never pass through the dashboard status API and are never
 * returned in audit events. The agent stores them beside the API secrets with
 * owner-only permissions. The dashboard can only submit a credential record
 * through the write-only handoff.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const sfs = require('./fsSecure');
const secretStore = require('./secretStore');

const FILE_NAME = 'ai-oauth.json';
const PROVIDERS = Object.freeze(['openai']);
const PLAN_SCOPE = 'chatgpt.tokens.use.direct';
const RESOURCE = 'https://api.openai.com/v1';
const TOKEN_ENDPOINT = 'https://auth.openai.com/api/accounts/oauth/token';
const KEY_RE = /^[\x20-\x7e]{16,16384}$/;
const ID_RE = /^[A-Za-z0-9._:-]{8,256}$/;
const EMAIL_RE = /^[^@\s]{1,200}@[^@\s]{1,200}$/;
const refreshing = new Map();

class OAuthStoreError extends Error {
  constructor(code) { super(code); this.code = code; }
}

function filePath(env = process.env) {
  return path.join(secretStore.secretsDir(env), FILE_NAME);
}

function checkDir(env, { create = false } = {}) {
  const dir = secretStore.secretsDir(env);
  let st;
  try { st = fs.lstatSync(dir); } catch (e) {
    if (e.code !== 'ENOENT') return 'unreadable';
    if (!create) return null;
    if (sfs.readOnly(env)) return 'read-only';
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
    st = fs.lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return 'insecure-dir';
  if (sfs.uid() !== null && st.uid !== sfs.uid()) return 'foreign-owner';
  if (st.mode & 0o7077) {
    if (!create) return 'insecure-dir';
    fs.chmodSync(dir, 0o700);
  }
  return null;
}

function readFile(env) {
  const problem = checkDir(env);
  if (problem) return { data: null, problem };
  const me = sfs.uid();
  return sfs.readJsonChecked(filePath(env), {
    owners: me === null ? null : new Set([me]),
    forbiddenMode: 0o077,
    singleLink: true,
    maxBytes: 128 * 1024,
  });
}

function rawCredential(provider, env) {
  if (!PROVIDERS.includes(provider)) return null;
  const r = readFile(env);
  const credentials = r.data && r.data.credentials && typeof r.data.credentials === 'object' ? r.data.credentials : {};
  const c = credentials[provider];
  return c && typeof c === 'object' ? c : null;
}

function scopesOf(c) {
  return Array.isArray(c && c.scopes) ? [...new Set(c.scopes.filter((s) => typeof s === 'string' && /^[a-z0-9._:-]{1,100}$/i.test(s)))].slice(0, 30) : [];
}

function normalizeCredential(c, now = Date.now()) {
  if (!c || typeof c !== 'object') throw new OAuthStoreError('invalid-credential');
  const required = ['idToken', 'accessToken', 'refreshToken'];
  for (const k of required) if (typeof c[k] !== 'string' || !KEY_RE.test(c[k])) throw new OAuthStoreError('invalid-credential');
  if (typeof c.clientId !== 'string' || typeof c.hostId !== 'string' || !ID_RE.test(c.clientId) || !ID_RE.test(c.hostId)) throw new OAuthStoreError('invalid-credential');
  const scopes = scopesOf(c);
  if (!scopes.includes(PLAN_SCOPE)) throw new OAuthStoreError('chatgpt-plan-not-authorized');
  const expiresAt = Number(c.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt < 0) throw new OAuthStoreError('invalid-credential');
  return {
    clientId: c.clientId.slice(0, 256),
    hostId: c.hostId.slice(0, 256),
    idToken: c.idToken,
    accessToken: c.accessToken,
    refreshToken: c.refreshToken,
    tokenType: typeof c.tokenType === 'string' && /^[A-Za-z-]{1,30}$/.test(c.tokenType) ? c.tokenType : 'Bearer',
    expiresAt: Math.round(expiresAt),
    scopes,
    subject: typeof c.subject === 'string' ? c.subject.slice(0, 256) : null,
    email: typeof c.email === 'string' && EMAIL_RE.test(c.email) ? c.email.slice(0, 200) : null,
    version: typeof c.version === 'string' && /^[a-f0-9]{16,64}$/.test(c.version) ? c.version : crypto.randomBytes(16).toString('hex'),
    savedAt: new Date(now).toISOString(),
  };
}

function write(env, credential) {
  const dir = secretStore.secretsDir(env);
  sfs.atomicWrite(filePath(env), JSON.stringify({ version: 1, credentials: { openai: credential } }), { mode: 0o600, wipeOld: true, env });
}

function mutate(env, fn) {
  if (sfs.readOnly(env)) throw new OAuthStoreError('read-only');
  const problem = checkDir(env, { create: true });
  if (problem) throw new OAuthStoreError(problem);
  return sfs.withLock(path.join(secretStore.secretsDir(env), '.oauth.lock'), () => {
    const current = rawCredential('openai', env);
    const next = fn(current ? { ...current } : null);
    if (!next) sfs.removeWiped(filePath(env), { env });
    else write(env, normalizeCredential(next));
    return next;
  });
}

function saveCredential(provider, credential, { env = process.env, now = Date.now() } = {}) {
  if (!PROVIDERS.includes(provider)) throw new OAuthStoreError('unknown-provider');
  const normalized = normalizeCredential(credential, now);
  mutate(env, () => normalized);
  return status(provider, { env });
}

function getCredential(provider, { env = process.env } = {}) {
  const c = rawCredential(provider, env);
  if (!c) return null;
  try { return normalizeCredential(c, Date.now()); } catch { return null; }
}

function status(provider, { env = process.env } = {}) {
  if (!PROVIDERS.includes(provider)) return { configured: false, connected: false, source: null, version: null, email: null, scopes: [], expiresAt: null, problem: 'unknown-provider' };
  const r = readFile(env);
  const c = rawCredential(provider, env);
  if (r.problem) return { configured: false, connected: false, source: null, version: null, email: null, scopes: [], expiresAt: null, problem: r.problem };
  if (!c) return { configured: false, connected: false, source: null, version: null, email: null, scopes: [], expiresAt: null, problem: null };
  let n;
  try { n = normalizeCredential(c); } catch (e) {
    return { configured: false, connected: false, source: null, version: null, email: null, scopes: [], expiresAt: null, problem: e.code || 'invalid-credential' };
  }
  return {
    configured: true,
    connected: true,
    source: 'agent-oauth',
    version: n.version,
    email: n.email,
    scopes: n.scopes,
    expiresAt: new Date(n.expiresAt).toISOString(),
    problem: null,
  };
}

function allStatus({ env = process.env } = {}) {
  return { openai: status('openai', { env }) };
}

function knownSecrets({ env = process.env } = {}) {
  const c = getCredential('openai', { env });
  return c ? [c.idToken, c.accessToken, c.refreshToken].filter(Boolean) : [];
}

function removeCredential(provider, { env = process.env } = {}) {
  if (!PROVIDERS.includes(provider)) throw new OAuthStoreError('unknown-provider');
  const old = rawCredential(provider, env);
  mutate(env, () => null);
  return { removed: !!old };
}

async function accessToken({ provider = 'openai', env = process.env, request, now = Date.now() } = {}) {
  if (!request || typeof request !== 'function') throw new OAuthStoreError('request-required');
  const current = getCredential(provider, { env });
  if (!current) throw new OAuthStoreError('oauth-missing');
  if (current.expiresAt > now + 60 * 1000) return current.accessToken;
  if (!current.refreshToken) throw new OAuthStoreError('oauth-expired');
  const key = String(secretStore.secretsDir(env)) + ':' + provider;
  if (refreshing.has(key)) return refreshing.get(key);
  const p = (async () => {
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: current.clientId,
      refresh_token: current.refreshToken,
      resource: RESOURCE,
    }).toString();
    let response;
    try {
      response = await request({
        url: TOKEN_ENDPOINT,
        kind: 'cloud',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body,
        timeoutMs: 30000,
        env,
      });
    } catch (e) {
      throw new OAuthStoreError((e && e.code) || 'oauth-refresh-failed');
    }
    if (!response || response.status < 200 || response.status >= 300) throw new OAuthStoreError('oauth-refresh-failed');
    let token;
    try { token = JSON.parse(response.body); } catch { throw new OAuthStoreError('oauth-refresh-failed'); }
    if (typeof token.access_token !== 'string' || !KEY_RE.test(token.access_token)) throw new OAuthStoreError('oauth-refresh-failed');
    const refreshed = {
      ...current,
      accessToken: token.access_token,
      refreshToken: typeof token.refresh_token === 'string' && KEY_RE.test(token.refresh_token) ? token.refresh_token : current.refreshToken,
      idToken: typeof token.id_token === 'string' && KEY_RE.test(token.id_token) ? token.id_token : current.idToken,
      expiresAt: Date.now() + Math.max(60, Number(token.expires_in) || 3600) * 1000,
      scopes: typeof token.scope === 'string' ? token.scope.split(/\s+/) : current.scopes,
      version: crypto.randomBytes(16).toString('hex'),
    };
    saveCredential(provider, refreshed, { env });
    return refreshed.accessToken;
  })();
  refreshing.set(key, p);
  try { return await p; } finally { refreshing.delete(key); }
}

module.exports = {
  FILE_NAME, PROVIDERS, PLAN_SCOPE, RESOURCE, TOKEN_ENDPOINT, OAuthStoreError,
  secretsDir: secretStore.secretsDir, filePath, status, allStatus, knownSecrets,
  getCredential, saveCredential, removeCredential, accessToken,
};
