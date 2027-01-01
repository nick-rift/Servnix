'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ADAPTERS } = require('../server/lib/ai/providers');

const gemini = ADAPTERS['google-gemini'];
const fakeKey = ['AIza', 'TEST', 'NOT', 'REAL', 'KEY'].join('-');

test('Google Gemini: offizieller API-Key-Header, GenerateContent und Modellliste', () => {
  assert.deepStrictEqual(gemini.target(), {
    ok: true,
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    kind: 'cloud',
  });
  const request = gemini.chatRequest({ model: 'gemini-2.5-flash', system: 'system', user: 'user', maxTokens: 321, key: fakeKey });
  assert.strictEqual(request.path, '/models/gemini-2.5-flash:generateContent');
  assert.strictEqual(request.headers['x-goog-api-key'], fakeKey);
  assert.deepStrictEqual(JSON.parse(request.body), {
    systemInstruction: { parts: [{ text: 'system' }] },
    contents: [{ role: 'user', parts: [{ text: 'user' }] }],
    generationConfig: { maxOutputTokens: 321, responseMimeType: 'application/json' },
  });
  assert.deepStrictEqual(gemini.parseModels(JSON.stringify({ models: [
    { name: 'models/gemini-2.5-flash' },
    { name: 'models/gemini-2.5-pro' },
    { name: 'models/ignored model' },
  ] })), ['gemini-2.5-flash', 'gemini-2.5-pro']);
});

test('Google Gemini: Antwort und Token-Metadaten werden korrekt gelesen', () => {
  const result = gemini.parseChat(JSON.stringify({
    candidates: [{ content: { parts: [{ text: '{"ok":' }, { text: 'true}' }] } }],
    usageMetadata: { promptTokenCount: 12, candidatesTokenCount: 7 },
  }));
  assert.deepStrictEqual(result, { content: '{"ok":true}', usage: { input: 12, output: 7 } });
  assert.throws(() => gemini.parseChat(JSON.stringify({ candidates: [] })), (e) => e.code === 'invalid-response');
});
