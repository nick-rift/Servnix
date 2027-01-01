'use strict';

/**
 * ai/providers.js – einheitliche Adapter-Schnittstelle je Anbieter.
 *
 * Jeder Adapter beschreibt NUR, wie eine Anfrage aussieht und wie die Antwort
 * gelesen wird. Er fuehrt selbst nichts aus – gesendet wird ausschliesslich
 * ueber ai/httpClient.js (SSRF-, TLS-, Redirect-, Timeout-Regeln).
 *
 *   {
 *     id, label,
 *     target(prov, env)        -> { ok, baseUrl, kind } | { ok:false, reason }
 *     needsKey(kind)           -> boolean
 *     chatRequest({ model, system, user, maxTokens, key }) -> { path, headers, body }
 *     parseChat(text)          -> { content, usage:{ input, output } }   (wirft bei Ungueltigem)
 *     modelsRequest({ key })   -> { path, headers }    (null = kein Abruf moeglich)
 *     parseModels(text)        -> string[]             (wirft bei Ungueltigem)
 *   }
 *
 * Die Model-ID ist frei konfigurierbar; es gibt keine fest eingebaute Liste.
 * Nichts gilt als "funktioniert", bevor ein echter Verbindungstest erfolgreich war.
 */

const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/;

class ProviderParseError extends Error {
  constructor(code = 'invalid-response') { super(code); this.code = code; }
}

function parseJson(text) {
  try { return JSON.parse(text); } catch { throw new ProviderParseError(); }
}

function num(v) { const n = Number(v); return Number.isFinite(n) && n >= 0 ? Math.round(n) : 0; }

function idsFrom(list, field) {
  if (!Array.isArray(list)) throw new ProviderParseError();
  return [...new Set(list.map((m) => (m && typeof m[field] === 'string' ? m[field] : null)).filter((m) => m && MODEL_RE.test(m)))].slice(0, 500);
}

function openaiModelIds(text) {
  const d = parseJson(text);
  const list = Array.isArray(d && d.data) ? d.data : Array.isArray(d && d.models) ? d.models : null;
  if (!list) throw new ProviderParseError();
  const visible = list.filter((m) => !m || !m.visibility || m.visibility === 'list');
  return [...new Set(visible.map((m) => m && (m.slug || m.id)).filter((m) => typeof m === 'string' && MODEL_RE.test(m)))].slice(0, 500);
}

const json = { 'Content-Type': 'application/json', Accept: 'application/json' };

/* ------------------------------------------------------------------ OpenAI-Familie */

function openaiChat(useCompletionTokens) {
  return ({ model, system, user, maxTokens, key }) => ({
    path: '/chat/completions',
    headers: { ...json, ...(key ? { Authorization: `Bearer ${key}` } : {}) },
    body: JSON.stringify({
      model,
      messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
      ...(useCompletionTokens ? { max_completion_tokens: maxTokens } : { max_tokens: maxTokens }),
      ...(useCompletionTokens ? { response_format: { type: 'json_object' } } : {}),
    }),
  });
}

function openaiParse(text) {
  const d = parseJson(text);
  const msg = d && Array.isArray(d.choices) && d.choices[0] && d.choices[0].message;
  if (!msg || typeof msg.content !== 'string') throw new ProviderParseError();
  return { content: msg.content, usage: { input: num(d.usage && d.usage.prompt_tokens), output: num(d.usage && d.usage.completion_tokens) } };
}

function openaiResponses({ model, system, user, key }) {
  return {
    path: '/responses',
    headers: { ...json, Authorization: 'Bearer ' + key },
    body: JSON.stringify({ model, instructions: system, input: [{ role: 'user', content: user }], store: false, stream: true }),
  };
}

function openaiResponsesParse(text) {
  let content = '';
  let usage = { input: 0, output: 0 };
  let completed = false;
  let failure = null;
  for (const block of String(text || '').split(/\r?\n\r?\n/)) {
    const data = block.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => line.slice(5).trim()).join('\n');
    if (!data || data === '[DONE]') continue;
    let event;
    try { event = JSON.parse(data); } catch { throw new ProviderParseError('invalid-response'); }
    if (event.type === 'response.output_text.delta' && typeof event.delta === 'string') content += event.delta;
    if (event.type === 'response.completed') {
      completed = true;
      const u = event.response && event.response.usage;
      usage = { input: num(u && (u.input_tokens || u.prompt_tokens)), output: num(u && (u.output_tokens || u.completion_tokens)) };
    }
    if (event.type === 'response.failed' || event.type === 'response.incomplete' || event.type === 'error') {
      failure = event.response && event.response.error && event.response.error.code || event.error && event.error.code || 'provider-error';
    }
  }
  if (failure) throw new ProviderParseError(failure);
  if (!completed || !content) throw new ProviderParseError('incomplete-response');
  return { content, usage };
}

const openai = {
  id: 'openai',
  label: 'OpenAI',
  target: () => ({ ok: true, baseUrl: 'https://api.openai.com/v1', kind: 'cloud' }),
  needsKey: () => true,
  chatRequest: openaiChat(true),
  oauthChatRequest: openaiResponses,
  parseChat: openaiParse,
  oauthParseChat: openaiResponsesParse,
  modelsRequest: ({ key }) => ({ path: '/models', headers: { Accept: 'application/json', Authorization: 'Bearer ' + key } }),
  parseModels: openaiModelIds,
};

const openaiCompatible = {
  id: 'openai-compatible',
  label: 'OpenAI-kompatibel',
  target: (prov) => {
    if (!prov || !prov.baseUrl) return { ok: false, reason: 'base-url-missing' };
    let u;
    try { u = new URL(prov.baseUrl); } catch { return { ok: false, reason: 'invalid-url' }; }
    return { ok: true, baseUrl: prov.baseUrl.replace(/\/+$/, ''), kind: u.hostname === '127.0.0.1' ? 'local-openai-compatible' : 'cloud' };
  },
  // Lokale Server (LM Studio, vLLM) brauchen oft keinen Key; gehostete Anbieter schon.
  needsKey: (kind) => kind === 'cloud',
  chatRequest: openaiChat(false),
  parseChat: openaiParse,
  modelsRequest: ({ key }) => ({ path: '/models', headers: { Accept: 'application/json', ...(key ? { Authorization: `Bearer ${key}` } : {}) } }),
  parseModels: (text) => idsFrom(parseJson(text).data, 'id'),
};

/* ------------------------------------------------------------------ Anthropic */

const ANTHROPIC_VERSION = '2023-06-01';
const anthropic = {
  id: 'anthropic',
  label: 'Anthropic (Claude)',
  target: () => ({ ok: true, baseUrl: 'https://api.anthropic.com/v1', kind: 'cloud' }),
  needsKey: () => true,
  chatRequest: ({ model, system, user, maxTokens, key }) => ({
    path: '/messages',
    headers: { ...json, 'x-api-key': key, 'anthropic-version': ANTHROPIC_VERSION },
    body: JSON.stringify({ model, max_tokens: maxTokens, system, messages: [{ role: 'user', content: user }] }),
  }),
  parseChat: (text) => {
    const d = parseJson(text);
    if (!d || !Array.isArray(d.content)) throw new ProviderParseError();
    const content = d.content.filter((c) => c && c.type === 'text' && typeof c.text === 'string').map((c) => c.text).join('');
    if (!content) throw new ProviderParseError();
    return { content, usage: { input: num(d.usage && d.usage.input_tokens), output: num(d.usage && d.usage.output_tokens) } };
  },
  modelsRequest: ({ key }) => ({ path: '/models', headers: { Accept: 'application/json', 'x-api-key': key, 'anthropic-version': ANTHROPIC_VERSION } }),
  parseModels: (text) => idsFrom(parseJson(text).data, 'id'),
};

/* ------------------------------------------------------------------ Ollama */

const ollama = {
  id: 'ollama',
  label: 'Ollama (lokal)',
  target: (_prov, env = process.env) => ({ ok: true, baseUrl: `http://127.0.0.1:${Number(env.AI_OLLAMA_PORT || 11434)}`, kind: 'local-ollama' }),
  needsKey: () => false,
  chatRequest: ({ model, system, user, maxTokens }) => ({
    path: '/api/chat',
    headers: json,
    body: JSON.stringify({ model, stream: false, format: 'json', options: { num_predict: maxTokens }, messages: [{ role: 'system', content: system }, { role: 'user', content: user }] }),
  }),
  parseChat: (text) => {
    const d = parseJson(text);
    if (!d || !d.message || typeof d.message.content !== 'string') throw new ProviderParseError();
    return { content: d.message.content, usage: { input: num(d.prompt_eval_count), output: num(d.eval_count) } };
  },
  modelsRequest: () => ({ path: '/api/tags', headers: { Accept: 'application/json' } }),
  parseModels: (text) => idsFrom(parseJson(text).models, 'name'),
};

/* ------------------------------------------------------------------ Google Gemini */

const googleGemini = {
  id: 'google-gemini',
  label: 'Google Gemini',
  target: () => ({ ok: true, baseUrl: 'https://generativelanguage.googleapis.com/v1beta', kind: 'cloud' }),
  needsKey: () => true,
  chatRequest: ({ model, system, user, maxTokens, key }) => ({
    path: `/models/${encodeURIComponent(model)}:generateContent`,
    headers: { ...json, 'x-goog-api-key': key },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: system }] },
      contents: [{ role: 'user', parts: [{ text: user }] }],
      generationConfig: { maxOutputTokens: maxTokens, responseMimeType: 'application/json' },
    }),
  }),
  parseChat: (text) => {
    const d = parseJson(text);
    const parts = d && d.candidates && d.candidates[0] && d.candidates[0].content && d.candidates[0].content.parts;
    const content = Array.isArray(parts) ? parts.filter((p) => p && typeof p.text === 'string').map((p) => p.text).join('') : '';
    if (!content) throw new ProviderParseError();
    const u = d.usageMetadata || {};
    return { content, usage: { input: num(u.promptTokenCount), output: num(u.candidatesTokenCount) } };
  },
  modelsRequest: ({ key }) => ({ path: '/models', headers: { Accept: 'application/json', 'x-goog-api-key': key } }),
  parseModels: (text) => {
    const d = parseJson(text);
    if (!Array.isArray(d && d.models)) throw new ProviderParseError();
    return [...new Set(d.models.map((m) => {
      if (!m || typeof m.name !== 'string') return null;
      return m.name.replace(/^models\//, '');
    }).filter((m) => m && MODEL_RE.test(m)))].slice(0, 500);
  },
};

const ADAPTERS = Object.freeze({ openai, anthropic, ollama, 'openai-compatible': openaiCompatible, 'google-gemini': googleGemini });

/** HTTP-Status -> ehrlicher Fehlercode. */
function classifyStatus(status, op, text = '') {
  if (status >= 200 && status < 300) return null;
  if (status === 401 || status === 403) return 'invalid-key';
  if (status === 404) return op === 'chat' ? 'model-unavailable' : 'provider-error';
  if (status === 429) return 'rate-limited-by-provider';
  if (status === 400 && /model/i.test(String(text).slice(0, 2000))) return 'model-unavailable';
  if (status >= 500) return 'provider-error';      // voruebergehend -> Wiederholung erlaubt
  if (status >= 400) return 'request-rejected';     // Anfrage abgelehnt -> keine Wiederholung
  return 'unexpected-status';
}

module.exports = { ADAPTERS, ProviderParseError, classifyStatus, MODEL_RE, ANTHROPIC_VERSION };
