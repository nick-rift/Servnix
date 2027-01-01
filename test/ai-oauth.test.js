'use strict';

/**
 * Tests for the official ChatGPT-plan connection.
 * No provider is contacted here: the OAuth boundary and the agent-side
 * credential handling are tested with deterministic local responses.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { test, after } = require('node:test');
const assert = require('node:assert/strict');

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-oauth-'));
const ENV = {
  SERVNIX_DATA_DIR: DATA,
  SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, 'agent-secrets'),
  DASHBOARD_PORT: '3127',
};

const oauthStore = require('../server/lib/ai/oauthStore');
const chatgptOAuth = require('../server/lib/ai/chatgptOAuth');
const { ADAPTERS } = require('../server/lib/ai/providers');
const usage = require('../server/lib/ai/usage');

after(() => fs.rmSync(DATA, { recursive: true, force: true }));

function credential(expiresAt = Date.now() + 3600_000) {
  return {
    clientId: 'client.servnix-2027',
    hostId: 'host.servnix-2027',
    idToken: 'id-token-value-123456',
    accessToken: 'access-token-value-123456',
    refreshToken: 'refresh-token-value-123456',
    expiresAt,
    scopes: ['openid', oauthStore.PLAN_SCOPE],
    subject: 'account-subject',
    email: 'nick@example.test',
  };
}

test('ChatGPT plan: Responses-Adapter nutzt Bearer, stream und store:false', () => {
  const adapter = ADAPTERS.openai;
  assert.equal(typeof adapter.oauthChatRequest, 'function');
  assert.equal(typeof adapter.oauthParseChat, 'function');
  const req = adapter.oauthChatRequest({
    model: 'gpt-4o-mini',
    system: 'trusted instructions',
    user: 'summarized incident',
    key: 'oauth-access-token',
  });
  assert.equal(req.path, '/responses');
  assert.equal(req.headers.Authorization, 'Bearer oauth-access-token');
  const body = JSON.parse(req.body);
  assert.deepEqual(body, {
    model: 'gpt-4o-mini',
    instructions: 'trusted instructions',
    input: [{ role: 'user', content: 'summarized incident' }],
    store: false,
    stream: true,
  });
  assert.equal(body.max_output_tokens, undefined);
});

test('ChatGPT plan: SSE-Antwort wird vollständig und ohne Zusatzdaten gelesen', () => {
  const sse = [
    'event: response.output_text.delta',
    'data: {"type":"response.output_text.delta","delta":"{\\"ok\\":"}',
    '',
    'data: {"type":"response.output_text.delta","delta":"true}"}',
    '',
    'data: {"type":"response.completed","response":{"usage":{"input_tokens":11,"output_tokens":4}}}',
    '',
  ].join('\n');
  assert.deepEqual(ADAPTERS.openai.oauthParseChat(sse), {
    content: '{"ok":true}',
    usage: { input: 11, output: 4 },
  });
  assert.throws(() => ADAPTERS.openai.oauthParseChat('data: {"type":"response.output_text.delta","delta":"x"}\n\n'), /incomplete-response/);
});

test('OAuth-Status enthält keine Tokens und speichert Credentials nur mit 0600', () => {
  const st = oauthStore.saveCredential('openai', credential(), { env: ENV });
  assert.deepEqual(
    { configured: st.configured, connected: st.connected, source: st.source, email: st.email },
    { configured: true, connected: true, source: 'agent-oauth', email: 'nick@example.test' },
  );
  const secretFile = oauthStore.filePath(ENV);
  assert.equal(fs.statSync(secretFile).mode & 0o777, 0o600);
  const statusText = JSON.stringify(oauthStore.status('openai', { env: ENV }));
  assert.equal(statusText.includes('access-token-value'), false);
  assert.equal(statusText.includes('refresh-token-value'), false);
  assert.deepEqual(oauthStore.status('openai', { env: ENV }).scopes, ['openid', oauthStore.PLAN_SCOPE]);
});

test('OAuth-Access-Token wird vor Ablauf direkt verwendet und danach einmalig erneuert', async () => {
  oauthStore.saveCredential('openai', credential(Date.now() - 1000), { env: ENV });
  const calls = [];
  const request = async (spec) => {
    calls.push(spec);
    return {
      status: 200,
      body: JSON.stringify({
        access_token: 'new-access-token-value-123',
        refresh_token: 'new-refresh-token-value-123',
        expires_in: 3600,
        scope: 'openid ' + oauthStore.PLAN_SCOPE,
      }),
    };
  };
  assert.equal(await oauthStore.accessToken({ env: ENV, request }), 'new-access-token-value-123');
  assert.equal(calls.length, 1);
  assert.match(calls[0].body, /grant_type=refresh_token/);
  assert.match(calls[0].body, /resource=https%3A%2F%2Fapi.openai.com%2Fv1/);
  assert.equal(await oauthStore.accessToken({ env: ENV, request }), 'new-access-token-value-123');
  assert.equal(calls.length, 1);
  assert.deepEqual(oauthStore.status('openai', { env: ENV }).scopes, ['openid', oauthStore.PLAN_SCOPE]);
});

test('ChatGPT-Abo-Verbindung braucht keine API-Preise für das Kostenlimit', () => {
  const provider = { authMode: 'chatgpt-plan', model: 'gpt-4o-mini', priceInputPerMTok: null, priceOutputPerMTok: null };
  assert.equal(usage.isSubscription('openai', provider), true);
  assert.equal(usage.check({
    providers: { openai: provider },
    maxRequestsPerHour: 20,
    dailyTokenLimit: 50_000,
    maxTokensPerRequest: 1024,
    monthlyCostLimit: 0,
  }, 'openai', { inputTokens: 100 }).ok, true);
});

test('OAuth-Start erzeugt exakten Loopback-Callback und PKCE-Parameter', () => {
  const started = chatgptOAuth.start({ env: ENV, sessionKey: 'session-1', now: Date.now() });
  const url = new URL(started.authorizationUrl);
  assert.equal(started.redirectUri, 'http://127.0.0.1:3127/auth/callback');
  assert.equal(url.searchParams.get('redirect_uri'), started.redirectUri);
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.match(url.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]{20,}$/);
  assert.match(url.searchParams.get('state'), /^[A-Za-z0-9_-]{20,}$/);
  assert.match(url.searchParams.get('nonce'), /^[A-Za-z0-9_-]{20,}$/);
  assert.match(url.searchParams.get('scope'), /chatgpt\.tokens\.use\.direct/);
  assert.equal(url.searchParams.has('code_verifier'), false);
  assert.rejects(() => chatgptOAuth.complete({ state: 'not-the-pending-state', code: 'x' }, { env: ENV, sessionKey: 'session-1' }), /invalid-oauth-state/);
});
