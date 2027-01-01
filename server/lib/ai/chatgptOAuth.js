'use strict';

/**
 * ai/chatgptOAuth.js – official Sign in with ChatGPT flow for the dashboard.
 *
 * The flow is public-client OAuth with PKCE. The callback only accepts the
 * exact loopback URI, validates state/nonce/PKCE and the ID-token signature,
 * then hands the credential once to the root agent. Tokens are never returned
 * to the browser or written to an audit event.
 */

const crypto = require('crypto');
const configStore = require('./configStore');
const handoff = require('./handoff');
const httpClient = require('./httpClient');

const AUTHORIZE_ENDPOINT = 'https://auth.openai.com/api/accounts/authorize';
const JWKS_ENDPOINT = 'https://auth.openai.com/.well-known/jwks.json';
const ISSUER = 'https://auth.openai.com';
const RESOURCE = 'https://api.openai.com/v1';
const CALLBACK_PATH = '/auth/callback';
const DYNAMIC_CLIENT = 'dynamic_agent_client';
const PLAN_SCOPE = 'chatgpt.tokens.use.direct';
const TOKEN_ENDPOINT = 'https://auth.openai.com/api/accounts/oauth/token';
const SCOPE = 'openid profile email offline_access resource.invoke chatgpt.tokens.use.direct';
const MAX_PENDING_MS = 10 * 60 * 1000;
const pending = new Map();
let jwksCache = { at: 0, keys: [] };

class OAuthFlowError extends Error {
  constructor(code) { super(code); this.code = code; }
}

const b64url = (v) => Buffer.from(v).toString('base64url');

function randomText(bytes = 32) { return crypto.randomBytes(bytes).toString('base64url'); }

function hostIdFrom(provider) {
  return provider && typeof provider.chatgptHostId === 'string' && /^[A-Za-z0-9._:-]{8,256}$/.test(provider.chatgptHostId)
    ? provider.chatgptHostId
    : 'urn:uuid:' + crypto.randomUUID();
}

function callbackPort(env) {
  const n = Number(env.DASHBOARD_PORT || env.PORT || 3000);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 3000;
}

function callbackUri(env) {
  return 'http://127.0.0.1:' + callbackPort(env) + CALLBACK_PATH;
}

function cleanPending(now = Date.now()) {
  for (const [state, item] of pending) if (now - item.createdAt > MAX_PENDING_MS) pending.delete(state);
}

function decodeJwt(token) {
  if (typeof token !== 'string') throw new OAuthFlowError('invalid-id-token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new OAuthFlowError('invalid-id-token');
  let header; let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { throw new OAuthFlowError('invalid-id-token'); }
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !claims || typeof claims !== 'object') {
    throw new OAuthFlowError('invalid-id-token');
  }
  return { parts, header, claims };
}

async function jwks({ env }) {
  if (Date.now() - jwksCache.at < 60 * 60 * 1000 && jwksCache.keys.length) return jwksCache.keys;
  const r = await httpClient.request({ url: JWKS_ENDPOINT, kind: 'cloud', method: 'GET', headers: { Accept: 'application/json' }, timeoutMs: 10000, env });
  if (!r || r.status < 200 || r.status >= 300) throw new OAuthFlowError('jwks-unavailable');
  let d;
  try { d = JSON.parse(r.body); } catch { throw new OAuthFlowError('jwks-invalid'); }
  if (!d || !Array.isArray(d.keys)) throw new OAuthFlowError('jwks-invalid');
  jwksCache = { at: Date.now(), keys: d.keys.slice(0, 20) };
  return jwksCache.keys;
}

async function validateIdToken(token, { clientId, nonce, env }) {
  const decoded = decodeJwt(token);
  const c = decoded.claims;
  const audience = Array.isArray(c.aud) ? c.aud : [c.aud];
  const now = Math.floor(Date.now() / 1000);
  if (c.iss !== ISSUER || !audience.includes(clientId) || c.nonce !== nonce || typeof c.sub !== 'string' || !c.sub) {
    throw new OAuthFlowError('invalid-id-token');
  }
  if (!Number.isFinite(Number(c.exp)) || Number(c.exp) < now - 5) throw new OAuthFlowError('id-token-expired');
  if (c.nbf !== undefined && Number(c.nbf) > now + 5) throw new OAuthFlowError('id-token-not-active');
  const key = (await jwks({ env })).find((k) => k && k.kid === decoded.header.kid);
  if (!key) {
    jwksCache = { at: 0, keys: [] };
    throw new OAuthFlowError('unknown-id-token-key');
  }
  let publicKey;
  try { publicKey = crypto.createPublicKey({ key, format: 'jwk' }); } catch { throw new OAuthFlowError('invalid-id-token'); }
  const verify = crypto.createVerify('RSA-SHA256');
  verify.update(decoded.parts[0] + '.' + decoded.parts[1]);
  verify.end();
  let valid = false;
  try { valid = verify.verify(publicKey, Buffer.from(decoded.parts[2], 'base64url')); } catch { valid = false; }
  if (!valid) throw new OAuthFlowError('invalid-id-token');
  return c;
}

function start({ env = process.env, sessionKey = null, now = Date.now() } = {}) {
  cleanPending(now);
  const cfg = configStore.load({ env });
  const provider = cfg.providers.openai || {};
  const hostId = hostIdFrom(provider);
  if (!provider.chatgptHostId) configStore.upsertProvider('openai', { chatgptHostId: hostId }, { env });
  const clientId = typeof provider.chatgptClientId === 'string' && provider.chatgptClientId ? provider.chatgptClientId : DYNAMIC_CLIENT;
  const state = randomText();
  const nonce = randomText();
  const verifier = randomText(48);
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const redirectUri = callbackUri(env);
  pending.set(state, { state, nonce, verifier, redirectUri, clientId, hostId, sessionKey, createdAt: now });
  const q = new URLSearchParams({
    client_id: clientId,
    ext_agent_host_id: hostId,
    response_type: 'code',
    redirect_uri: redirectUri,
    scope: SCOPE,
    resource: RESOURCE,
    state,
    nonce,
    code_challenge_method: 'S256',
    code_challenge: challenge,
  });
  if (clientId === DYNAMIC_CLIENT) q.set('agent_name_hint', 'Servnix');
  return { authorizationUrl: AUTHORIZE_ENDPOINT + '?' + q.toString(), redirectUri };
}

async function exchange({ code, clientId, redirectUri, verifier, env }) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    code_verifier: verifier,
    redirect_uri: redirectUri,
    resource: RESOURCE,
  }).toString();
  const r = await httpClient.request({
    url: TOKEN_ENDPOINT,
    kind: 'cloud',
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body,
    timeoutMs: 30000,
    env,
  });
  if (!r || r.status < 200 || r.status >= 300) throw new OAuthFlowError('token-exchange-failed');
  let token;
  try { token = JSON.parse(r.body); } catch { throw new OAuthFlowError('token-exchange-failed'); }
  if (typeof token.access_token !== 'string' || typeof token.refresh_token !== 'string' || typeof token.id_token !== 'string') {
    throw new OAuthFlowError('token-response-incomplete');
  }
  return token;
}

async function complete(query, { env = process.env, sessionKey = null, now = Date.now() } = {}) {
  cleanPending(now);
  const state = typeof query.state === 'string' ? query.state : '';
  const item = pending.get(state);
  if (!item || (item.sessionKey && item.sessionKey !== sessionKey)) throw new OAuthFlowError('invalid-oauth-state');
  pending.delete(state);
  if (query.error) throw new OAuthFlowError(query.error === 'access_denied' ? 'consent-denied' : 'oauth-failed');
  const code = typeof query.code === 'string' ? query.code : '';
  if (!code) throw new OAuthFlowError('authorization-code-missing');
  const callbackClientId = typeof query.client_id === 'string' ? query.client_id : null;
  const clientId = item.clientId === DYNAMIC_CLIENT ? callbackClientId : item.clientId;
  if (!clientId || !/^[A-Za-z0-9._:-]{8,256}$/.test(clientId) || (item.clientId !== DYNAMIC_CLIENT && callbackClientId && callbackClientId !== item.clientId)) {
    throw new OAuthFlowError('client-registration-invalid');
  }
  const token = await exchange({ code, clientId, redirectUri: item.redirectUri, verifier: item.verifier, env });
  const granted = typeof token.scope === 'string' ? token.scope.split(/\s+/).filter(Boolean) : (typeof query.scope === 'string' ? query.scope.split(/\s+/).filter(Boolean) : []);
  if (!granted.includes(PLAN_SCOPE)) throw new OAuthFlowError('chatgpt-plan-not-authorized');
  const claims = await validateIdToken(token.id_token, { clientId, nonce: item.nonce, env });
  const credential = {
    clientId,
    hostId: item.hostId,
    idToken: token.id_token,
    accessToken: token.access_token,
    refreshToken: token.refresh_token,
    tokenType: token.token_type || 'Bearer',
    expiresAt: Date.now() + Math.max(60, Number(token.expires_in) || 3600) * 1000,
    scopes: granted,
    subject: claims.sub,
    email: typeof claims.email === 'string' ? claims.email : null,
  };
  let reqId;
  try {
    reqId = handoff.submit({ action: 'set-oauth', provider: 'openai', oauth: credential, requestedBy: null }, { env }).id;
    const r = await handoff.awaitResult(reqId, { env, timeoutMs: 12000 });
    if (r.state !== 'done' || !r.result || !r.result.ok) throw new OAuthFlowError((r.result && r.result.reason) || 'agent-not-ready');
    const before = configStore.load({ env }).providers.openai || {};
    configStore.upsertProvider('openai', {
      authMode: 'chatgpt-plan',
      chatgptClientId: clientId,
      chatgptHostId: item.hostId,
      chatgptEmail: typeof claims.email === 'string' ? claims.email : null,
      model: before.model || null,
    }, { env });
  } catch (e) {
    try { if (reqId) handoff.submit({ action: 'remove-oauth', provider: 'openai', requestedBy: null }, { env }); } catch { /* best effort */ }
    if (e instanceof OAuthFlowError) throw e;
    throw new OAuthFlowError((e && e.code) || 'oauth-store-failed');
  }
  return { ok: true, email: typeof claims.email === 'string' ? claims.email : null };
}

async function disconnect({ env = process.env } = {}) {
  let result = { ok: true, removed: false };
  try {
    const id = handoff.submit({ action: 'remove-oauth', provider: 'openai', requestedBy: null }, { env }).id;
    const r = await handoff.awaitResult(id, { env, timeoutMs: 10000 });
    if (r.state === 'done' && r.result) result = { ok: r.result.ok === true, removed: r.result.removed === true, reason: r.result.reason || null };
  } catch (e) {
    return { ok: false, reason: (e && e.code) || 'agent-not-ready' };
  }
  const current = configStore.load({ env }).providers.openai || {};
  try {
    configStore.upsertProvider('openai', { authMode: 'api-key', chatgptClientId: null, chatgptEmail: null, model: current.model || null }, { env });
  } catch (e) {
    return { ok: false, reason: (e && e.code) || 'config-write-failed' };
  }
  return result;
}

module.exports = {
  AUTHORIZE_ENDPOINT, JWKS_ENDPOINT, ISSUER, RESOURCE, CALLBACK_PATH, PLAN_SCOPE, TOKEN_ENDPOINT, OAuthFlowError,
  start, complete, disconnect, validateIdToken, decodeJwt, _pending: pending,
};
